//! Load linked NVIDIA CUBINs on a little-endian 64-bit host.
//!
//! Parse a trusted ELF64 `ET_EXEC` with [`Cubin::parse`] or use
//! [`Cubin::parse_with_alignment`] for device-specific alignment. Reserve device memory
//! matching [`Cubin::mapping_layout`], then call [`Cubin::relocate`] with its GPU
//! address and a writable host slice. Upload the resulting bytes once per module.
//! The runtime selects a compatible GPU, interprets `.nv.info` and launches kernels.
//!
//! ```rust,no_run
//! use elf_loader::{arch::cuda::Cubin, memory::VmAddr};
//!
//! # fn prepare(bytes: &[u8], gpu_address: usize) -> elf_loader::Result<()> {
//! let cubin = Cubin::parse(bytes)?;
//! let layout = cubin.mapping_layout();
//! // The runtime supplies an aligned GPU address and uploads the host buffer.
//! let mut image = vec![0; layout.len];
//! let base = VmAddr::new(gpu_address);
//! cubin.relocate(base, &mut image)?;
//! let entry = base + cubin.kernel("vector_add").expect("missing vector_add").offset;
//! # Ok(())
//! # }
//! ```
//!
//! The loader handles local 64-bit addresses (type 2) and split SASS immediates
//! (types 0x38 and 0x39). Split REL entries require zero placeholders.
//! Fatbinary selection, device linking and PTX compilation are outside this loader.

mod relocate;

use super::ArchKind;
use crate::{
    MmapError, Result, ShdrError,
    elf::{
        Elf64Layout, ElfClass, ElfDataEncoding, ElfFileType, ElfHeader, ElfSection,
        ElfSectionFlags, ElfSectionId, ElfSectionType, ElfStringTable, ElfSymbol, ElfSymbolType,
        ElfTarget, SectionTable,
    },
    input::{ElfReader, ElfReaderExt, IntoElfReader},
    memory::{VmAddr, VmOffset},
    os::{PageSize, SpaceLayout},
    segment::{CopyRegion, SectionLayout},
};
use alloc::{boxed::Box, vec, vec::Vec};

const STO_CUDA_ENTRY: u8 = 0x10;
const TARGET: ElfTarget = ElfTarget::new(
    ElfClass::ELF64,
    ElfDataEncoding::LSB,
    ArchKind::Cuda.e_machine(),
);

/// A parsed module and its reusable section layout. All offsets are relative
/// to the start of the GPU image. Original ELF section headers stay unchanged.
///
/// The loader trusts section links, string tables and symbol ranges. Malformed
/// input can panic during parsing, lookup or relocation.
pub struct Cubin<'a> {
    reader: Box<dyn ElfReader + 'a>,
    sm: u8,
    sections: SectionTable<Elf64Layout>,
    symtab: ElfSectionId,
    symbols: Vec<ElfSymbol<Elf64Layout>>,
    strings: Vec<u8>,
    offsets: Vec<Option<VmOffset>>,
    copies: Vec<CopyRegion>,
    layout: SpaceLayout,
}

/// A launchable SASS entry, identified by its original ELF symbol index.
#[derive(Clone, Copy)]
pub struct Kernel<'a> {
    /// Name from the linked symbol table, without a trailing NUL.
    pub name: &'a [u8],
    /// Index used by module-level `.nv.info` records.
    pub symbol_index: usize,
    /// Executable section containing the entry.
    pub section: ElfSection<'a, Elf64Layout>,
    /// Offset of the entry from the start of the module image.
    pub offset: VmOffset,
    /// Size of the entry's machine code in bytes.
    pub size: usize,
}

impl<'a> Cubin<'a> {
    /// Parses a trusted linked CUBIN using each section's `sh_addralign`.
    /// Use [`Self::parse_with_alignment`] if the device requires stricter alignment.
    pub fn parse<I: IntoElfReader>(input: I) -> Result<Self>
    where
        I::Reader: 'a,
    {
        Self::parse_with_alignment(input, |_| 1)
    }

    /// Parses a trusted linked CUBIN with a minimum alignment for each loadable section.
    ///
    /// `min_align` must return a power of two in bytes. Return 1 to use the ELF
    /// alignment. [`Self::mapping_layout`] reports the required base alignment.
    pub fn parse_with_alignment<I: IntoElfReader>(
        input: I,
        mut min_align: impl FnMut(ElfSection<'_, Elf64Layout>) -> usize,
    ) -> Result<Self>
    where
        I::Reader: 'a,
    {
        let reader = input.into_reader()?;
        if !cfg!(all(target_endian = "little", target_pointer_width = "64")) {
            return Err(crate::EhdrError::UnsupportedAbi {
                machine: TARGET.machine(),
                detail: "CUDA requires a little-endian 64-bit host",
            }
            .into());
        }
        let header = ElfHeader::<Elf64Layout>::read(&reader, TARGET)?;
        header.check_file_type(&[ElfFileType::EXEC])?;
        // CUDA ELF ABI 8 moved the SM number to the second byte of e_flags.
        let shift = if header.abi_version() >= 8 { 8 } else { 0 };
        let sm = (header.e_flags() >> shift) as u8;
        let sections =
            SectionTable::read(&reader, &header)?.ok_or(ShdrError::MissingSectionHeaders)?;
        let symtab = sections
            .iter()
            .find(|s| s.header().section_type() == ElfSectionType::SYMTAB)
            .ok_or(ShdrError::MissingSymbolTable)?;
        let table = symtab.header();
        let strtab = &sections.headers()[table.sh_link() as usize];
        let strings = reader.read_to_vec(strtab.sh_offset(), strtab.sh_size())?;
        let symbols = reader.read_to_vec(
            table.sh_offset(),
            table.entry_count::<ElfSymbol<Elf64Layout>>(),
        )?;
        let mut offsets = vec![None; sections.headers().len()];
        let mut plan = SectionLayout::new(0);
        let mut align = PageSize::BASE_BYTES;
        for section in sections.iter().filter(is_loadable) {
            let h = section.header();
            if !matches!(
                h.section_type(),
                ElfSectionType::PROGBITS | ElfSectionType::NOBITS
            ) || h.sh_addr() != 0
            {
                return Err(ShdrError::malformed("unsupported CUDA section layout").into());
            }
            let minimum = min_align(section);
            if !minimum.is_power_of_two() {
                return Err(MmapError::InvalidRange.into());
            }
            align = align.max(h.sh_addralign()).max(minimum);
            offsets[section.id().index()] = Some(VmOffset::new(plan.place(h, minimum)?));
        }
        let len = plan.padded_len(PageSize::BASE_BYTES)?;
        if len == 0 {
            return Err(ShdrError::malformed("empty CUDA image").into());
        }
        Ok(Self {
            reader: Box::new(reader),
            sm,
            symtab: symtab.id(),
            sections,
            symbols,
            strings,
            offsets,
            copies: plan.copies,
            layout: SpaceLayout {
                addr: None,
                len,
                align,
                offset: 0,
            },
        })
    }

    /// Target SM number, e.g. 120 for `sm_120`.
    pub fn sm(&self) -> u8 {
        self.sm
    }

    /// Original ELF input for reading launch metadata such as `.nv.info`.
    pub fn reader(&self) -> &dyn ElfReader {
        self.reader.as_ref()
    }

    /// Original sections, including host-only metadata.
    pub fn sections(&self) -> &SectionTable<Elf64Layout> {
        &self.sections
    }

    /// Device allocation size and alignment, excluding runtime prefetch padding.
    pub fn mapping_layout(&self) -> SpaceLayout {
        self.layout
    }

    /// Returns the offset of a resident section, or `None` for host-only and skipped sections.
    pub fn section_offset(&self, id: ElfSectionId) -> Option<VmOffset> {
        self.offsets.get(id.index()).copied().flatten()
    }

    fn name(&self, sym: &ElfSymbol<Elf64Layout>) -> &[u8] {
        ElfStringTable::new(&self.strings)
            .get_cstr(sym.st_name())
            .to_bytes()
    }

    /// Enumerates kernel entry points in symbol table order, excluding device helpers.
    pub fn kernels(&self) -> impl Iterator<Item = Kernel<'_>> {
        self.symbols
            .iter()
            .enumerate()
            .filter_map(|(symbol_index, sym)| {
                if sym.symbol_type() != ElfSymbolType::FUNC || sym.st_other() & STO_CUDA_ENTRY == 0
                {
                    return None;
                }
                let id = ElfSectionId::from_symbol_shndx(sym.st_shndx())?;
                let section = self.sections.get(id)?;
                let size = if sym.st_size() == 0 {
                    section.header().sh_size() - sym.st_value()
                } else {
                    sym.st_size()
                };
                let offset = self.section_offset(id)?.checked_add(sym.st_value())?;
                Some(Kernel {
                    name: self.name(sym),
                    symbol_index,
                    section,
                    offset,
                    size,
                })
            })
    }

    /// Finds a CUDA entry by exact ELF symbol name.
    pub fn kernel(&self, name: impl AsRef<[u8]>) -> Option<Kernel<'_>> {
        let name = name.as_ref();
        self.kernels().find(|k| k.name == name)
    }

    /// Returns the address of the first defined, addressable symbol with this name.
    /// Names containing NUL bytes never match.
    /// Absolute symbols keep their value. Use [`Self::kernel`] to select launchable entries.
    pub fn resolve_symbol(&self, base: VmAddr, name: impl AsRef<[u8]>) -> Option<VmAddr> {
        let name = name.as_ref();
        if name.contains(&0) {
            return None;
        }
        let strings = ElfStringTable::new(&self.strings);
        self.symbols
            .iter()
            .filter(|s| strings.matches_name(s.st_name(), name))
            .find_map(|s| self.resolve(base, s))
    }

    fn resolve(&self, base: VmAddr, sym: &ElfSymbol<Elf64Layout>) -> Option<VmAddr> {
        if sym.st_shndx().is_abs() {
            return Some(VmAddr::new(sym.st_value()));
        }
        let id = ElfSectionId::from_symbol_shndx(sym.st_shndx())?;
        base.checked_add(self.section_offset(id)?.checked_add(sym.st_value())?)
    }
}

fn is_loadable(section: &ElfSection<'_, Elf64Layout>) -> bool {
    let name = section.name();
    section.header().flags().contains(ElfSectionFlags::ALLOC)
        && !name.starts_with(b".nv.shared.")
        && !name.starts_with(b".nv.merc.")
}
