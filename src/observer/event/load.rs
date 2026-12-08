#[cfg(feature = "object")]
use crate::image::RawObject;
use crate::{
    arch::NativeArch,
    elf::{ElfHeader, ElfLayout, ElfPhdr, ElfProgramType, NativeElfLayout},
    image::{RawDynamic, StaticExec},
    input::{ElfReader, Path},
    memory::{HostRegion, RegionAccess},
    relocation::RelocationArch,
    tls::TlsResolver,
};

/// Event emitted after ELF program headers are available and before `PT_LOAD`
/// segments are mapped.
pub struct BeforeLoadEvent<'a, D: Send + Sync + 'static, L: ElfLayout = NativeElfLayout> {
    path: &'a Path,
    reader: &'a dyn ElfReader,
    ehdr: &'a ElfHeader<L>,
    phdrs: &'a [ElfPhdr<L>],
    user_data: &'a mut D,
}

impl<'a, D: Send + Sync + 'static, L: ElfLayout> BeforeLoadEvent<'a, D, L> {
    #[inline]
    pub(crate) const fn new(
        path: &'a Path,
        reader: &'a dyn ElfReader,
        ehdr: &'a ElfHeader<L>,
        phdrs: &'a [ElfPhdr<L>],
        user_data: &'a mut D,
    ) -> Self {
        Self {
            path,
            reader,
            ehdr,
            phdrs,
            user_data,
        }
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub const fn path(&self) -> &Path {
        self.path
    }

    /// Returns the ELF reader for the source object.
    #[inline]
    pub const fn reader(&self) -> &dyn ElfReader {
        self.reader
    }

    /// Returns the parsed ELF header.
    #[inline]
    pub const fn ehdr(&self) -> &ElfHeader<L> {
        self.ehdr
    }

    /// Returns the parsed program headers.
    #[inline]
    pub const fn phdrs(&self) -> &[ElfPhdr<L>] {
        self.phdrs
    }

    /// Returns whether the program headers contain `PT_DYNAMIC`.
    #[inline]
    pub fn is_dynamic(&self) -> bool {
        self.phdrs
            .iter()
            .any(|phdr| phdr.program_type() == ElfProgramType::DYNAMIC)
    }

    /// Returns immutable user data for this image.
    #[inline]
    pub const fn user_data(&self) -> &D {
        self.user_data
    }

    /// Returns mutable user data for this image.
    #[inline]
    pub fn user_data_mut(&mut self) -> &mut D {
        self.user_data
    }
}

/// A mapped and parsed ELF image, before relocation or initialization.
pub enum AfterLoadEvent<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// An image with a `PT_DYNAMIC` segment.
    Dynamic(&'a mut RawDynamic<D, Arch, R, Tls>),
    /// An image without a `PT_DYNAMIC` segment.
    Static(&'a mut StaticExec<D, Arch, R, Tls>),
    /// A relocatable object file (`ET_REL`).
    #[cfg(feature = "object")]
    Object(&'a mut RawObject<D, Arch, R, Tls>),
}
