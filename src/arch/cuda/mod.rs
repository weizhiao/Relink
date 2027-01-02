//! Load linked NVIDIA CUBINs on a little-endian 64-bit host.
//!
//! Parse a trusted ELF64 `ET_EXEC` with [`Cubin::parse`]. Reserve device memory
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
    Result, ShdrError,
    elf::{
        Elf64Layout, ElfClass, ElfDataEncoding, ElfFileType, ElfHeader, ElfSection,
        ElfSectionFlags, ElfSectionId, ElfSectionType, ElfSymbol, ElfSymbolType, ElfTarget,
        SectionTable, abi,
    },
    input::{ElfReader, ElfReaderExt, IntoElfReader},
    memory::{VmAddr, VmOffset},
    os::{PageSize, SpaceLayout},
    segment::{CopyRegion, SectionLayout},
};
use alloc::{boxed::Box, vec, vec::Vec};
use core::ffi::CStr;

const STO_CUDA_ENTRY: u8 = 0x10;
const TARGET: ElfTarget = ElfTarget::new(
    ElfClass::ELF64,
    ElfDataEncoding::LSB,
    ArchKind::Cuda.e_machine(),
);

/// A parsed module and its reusable section layout. All offsets are relative
/// to the start of the GPU image. Original ELF section headers stay unchanged.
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
    /// Parses a trusted linked CUBIN from a file, reader or byte slice.
    pub fn parse<I: IntoElfReader>(input: I) -> Result<Self>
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
        let strtab = sections
            .headers()
            .get(symtab.header().sh_link() as usize)
            .filter(|s| s.section_type() == ElfSectionType::STRTAB)
            .ok_or(ShdrError::malformed("invalid CUDA symbol string table"))?;
        let strings = reader.read_to_vec(strtab.sh_offset(), strtab.sh_size())?;
        let table = symtab.header();
        let symbols = reader.read_to_vec(
            table.sh_offset(),
            table.entry_count::<ElfSymbol<Elf64Layout>>(),
        )?;
        let mut offsets = vec![None; sections.headers().len()];
        let mut plan = SectionLayout::new(0);
        let mut align = PageSize::BASE_BYTES;
        for section in sections.iter().filter(is_loadable) {
            let h = section.header();
            let name = section.name();
            if !matches!(
                h.section_type(),
                ElfSectionType::PROGBITS | ElfSectionType::NOBITS
            ) || h.sh_addr() != 0
                || h.flags().bits() & u64::from(abi::SHF_COMPRESSED) != 0
                || !h.sh_addralign().max(1).is_power_of_two()
            {
                return Err(ShdrError::malformed("unsupported CUDA section layout").into());
            }
            // SASS entry addresses and constant bank bindings have stricter alignment
            // than the corresponding file sections on Blackwell.
            let minimum = if h.flags().contains(ElfSectionFlags::EXECINSTR) {
                256
            } else if name.starts_with(b".nv.constant") {
                64
            } else {
                1
            };
            align = align.max(h.sh_addralign());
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

    fn name(&self, sym: &ElfSymbol<Elf64Layout>) -> Option<&[u8]> {
        CStr::from_bytes_until_nul(self.strings.get(sym.st_name()..)?)
            .ok()
            .map(CStr::to_bytes)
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
                let h = section.header();
                if !h.flags().contains(ElfSectionFlags::EXECINSTR)
                    || h.section_type() != ElfSectionType::PROGBITS
                {
                    return None;
                }
                let available = h.sh_size().checked_sub(sym.st_value())?;
                let size = if sym.st_size() == 0 {
                    available
                } else {
                    sym.st_size()
                };
                if size == 0 || size > available {
                    return None;
                }
                let offset = self.section_offset(id)?.checked_add(sym.st_value())?;
                Some(Kernel {
                    name: self.name(sym)?,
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
    /// Absolute symbols keep their value. Use [`Self::kernel`] to select launchable entries.
    pub fn resolve_symbol(&self, base: VmAddr, name: impl AsRef<[u8]>) -> Option<VmAddr> {
        let name = name.as_ref();
        self.symbols
            .iter()
            .filter(|s| !s.is_undef() && self.name(s) == Some(name))
            .find_map(|s| self.resolve(base, s))
    }

    fn resolve(&self, base: VmAddr, sym: &ElfSymbol<Elf64Layout>) -> Option<VmAddr> {
        if sym.st_shndx().is_abs() {
            return Some(VmAddr::new(sym.st_value()));
        }
        let id = ElfSectionId::from_symbol_shndx(sym.st_shndx())?;
        if sym.st_value() > self.sections.get(id)?.header().sh_size() {
            return None;
        }
        base.checked_add(self.section_offset(id)?.checked_add(sym.st_value())?)
    }
}

fn is_loadable(section: &ElfSection<'_, Elf64Layout>) -> bool {
    let name = section.name();
    section.header().flags().contains(ElfSectionFlags::ALLOC)
        && !name.starts_with(b".nv.shared.")
        && !name.starts_with(b".nv.merc.")
}
