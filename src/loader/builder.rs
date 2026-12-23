use crate::{
    PhdrError, Result,
    arch::NativeArch,
    elf::{ElfDyn, ElfHeader, ElfLayout, ElfPhdr, ElfPhdrs, ElfProgramType},
    input::{ElfReader, ModuleSourceId, PathBuf},
    memory::{HostRegion, ImageMemory, MappedView, RegionAccess, VmAddr, VmOffset},
    os::ProtFlags,
    relocation::RelocationArch,
    runtime::Domain,
    segment::{ElfSegments, MemoryProtection},
    tls::{TlsInfo, TlsResolver},
};
use alloc::vec::Vec;
use core::ptr::NonNull;

pub(crate) struct DynamicSection<L: ElfLayout> {
    pub(crate) addr: VmAddr,
    pub(crate) entries: MappedView<ElfDyn<L>>,
}

pub(super) enum ImageSource<'a, L: ElfLayout> {
    Reader {
        reader: &'a dyn ElfReader,
        ehdr: ElfHeader<L>,
    },
    Mapped {
        path: PathBuf,
        entry: Option<VmAddr>,
    },
}

/// Mapped segments and metadata collected while processing program headers.
pub(crate) struct ImageBuilder<
    Tls,
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
> where
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
{
    /// Loader source path or caller-provided source identifier.
    pub(crate) path: PathBuf,

    /// Identity of the opened source.
    pub(crate) source_id: ModuleSourceId,

    /// ELF header, when the loader owns the original ELF header metadata.
    ehdr: Option<ElfHeader<Arch::Layout>>,

    /// Runtime entry point, if the image declares one.
    pub(crate) entry: Option<VmAddr>,

    /// GNU_RELRO memory protection.
    pub(crate) relro: Option<MemoryProtection>,

    /// Dynamic section entries
    pub(crate) dynamic: Option<DynamicSection<Arch::Layout>>,

    /// TLS information
    pub(crate) tls_info: Option<TlsInfo>,

    /// Whether to use static TLS
    pub(crate) static_tls: bool,

    /// Page size used for segment layout.
    page_size: usize,

    /// User-defined data
    pub(crate) user_data: D,

    /// Fixed runtime domain selected by the loader run.
    pub(crate) domain: Domain<Arch, Tls>,

    /// Memory segments
    pub(crate) segments: ElfSegments<R>,

    /// Interpreter path (PT_INTERP)
    pub(crate) interp: Option<&'static [u8]>,

    /// Pointer to the .eh_frame_hdr section (PT_GNU_EH_FRAME)
    pub(crate) eh_frame_hdr: Option<NonNull<u8>>,
}

impl<Tls, D: Send + Sync + 'static, Arch, R> ImageBuilder<Tls, D, Arch, R>
where
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    R: RegionAccess,
{
    pub(super) fn new(
        segments: ElfSegments<R>,
        source: ImageSource<'_, Arch::Layout>,
        phdrs: &[ElfPhdr<Arch::Layout>],
        static_tls: bool,
        page_size: usize,
        user_data: D,
        domain: Domain<Arch, Tls>,
    ) -> Result<Self> {
        let (path, source_id, ehdr, entry) = match source {
            ImageSource::Reader { reader, ehdr } => {
                let entry = match ehdr.e_entry() {
                    0 => None,
                    offset if ehdr.is_dylib() => Some(segments.base() + VmOffset::new(offset)),
                    addr => Some(VmAddr::new(addr)),
                };
                (reader.path().into(), reader.source_id(), Some(ehdr), entry)
            }
            ImageSource::Mapped { path, entry } => (path, ModuleSourceId::fresh(), None, entry),
        };
        let mut builder = Self {
            path,
            source_id,
            ehdr,
            entry,
            relro: None,
            dynamic: None,
            tls_info: None,
            static_tls,
            page_size,
            segments,
            user_data,
            domain,
            interp: None,
            eh_frame_hdr: None,
        };
        for phdr in phdrs {
            builder.parse_phdr(phdr)?;
        }
        Ok(builder)
    }

    fn parse_phdr(&mut self, phdr: &ElfPhdr<Arch::Layout>) -> Result<()> {
        match phdr.program_type() {
            ElfProgramType::DYNAMIC => {
                ElfDyn::<Arch::Layout>::entry_count(phdr.p_filesz())?;
                self.dynamic = Some(DynamicSection {
                    addr: self.segments.base() + phdr.p_vaddr(),
                    entries: self
                        .segments
                        .read_view::<ElfDyn<Arch::Layout>>(phdr.p_vaddr(), phdr.p_filesz())?,
                });
            }
            ElfProgramType::GNU_RELRO => {
                self.relro = Some(MemoryProtection::new(
                    self.segments.base() + phdr.p_vaddr(),
                    phdr.p_memsz(),
                    self.page_size,
                    ProtFlags::PROT_READ,
                ))
            }
            ElfProgramType::INTERP => {
                self.interp = Some(self.read_interp(phdr)?);
            }
            ElfProgramType::GNU_EH_FRAME => {
                self.eh_frame_hdr = Some(
                    self.segments
                        .host_ptr_range(self.segments.base() + phdr.p_vaddr(), phdr.p_filesz())
                        .ok_or_else(|| {
                            PhdrError::malformed(
                                "PT_GNU_EH_FRAME is not directly readable from mapped segments",
                            )
                        })?,
                );
            }
            ElfProgramType::TLS => {
                self.segments
                    .read_view::<u8>(phdr.p_vaddr(), phdr.p_filesz())?;
                self.tls_info = Some(TlsInfo::new(phdr));
            }
            _ => {}
        };
        Ok(())
    }

    fn read_interp(&self, phdr: &ElfPhdr<Arch::Layout>) -> Result<&'static [u8]> {
        let view = self
            .segments
            .read_view::<u8>(phdr.p_vaddr(), phdr.p_filesz())?;
        crate::elf::parse_interp(view.as_slice())
    }

    /// Borrow the mapped program headers when possible, otherwise copy the slice.
    pub(crate) fn create_phdrs(
        &self,
        phdrs: &[ElfPhdr<Arch::Layout>],
    ) -> Result<ElfPhdrs<Arch::Layout>> {
        for phdr in phdrs {
            if phdr.program_type() != ElfProgramType::PHDR {
                continue;
            }
            if let Ok(mapped) = self
                .segments
                .read_view::<ElfPhdr<Arch::Layout>>(phdr.p_vaddr(), phdr.p_memsz())
            {
                return Ok(ElfPhdrs::Mapped(mapped));
            }
        }

        let Some(ehdr) = &self.ehdr else {
            return Ok(ElfPhdrs::Vec(Vec::from(phdrs)));
        };
        let Some((phdr_start, phdr_end)) = ehdr.phdr_range()? else {
            return Ok(ElfPhdrs::Vec(Vec::from(phdrs)));
        };
        let phdr_size = phdr_end - phdr_start;
        for phdr in phdrs {
            if phdr.program_type() != ElfProgramType::LOAD {
                continue;
            }
            let seg_start = phdr.p_offset();
            let Some(seg_end) = seg_start.checked_add(phdr.p_filesz()) else {
                continue;
            };
            if seg_start <= phdr_start && phdr_end <= seg_end {
                let Some(phdr_vaddr) = phdr.p_vaddr().checked_add(phdr_start - seg_start) else {
                    continue;
                };
                if let Ok(mapped) = self
                    .segments
                    .read_view::<ElfPhdr<Arch::Layout>>(phdr_vaddr, phdr_size)
                {
                    return Ok(ElfPhdrs::Mapped(mapped));
                }
            }
        }

        Ok(ElfPhdrs::Vec(Vec::from(phdrs)))
    }
}
