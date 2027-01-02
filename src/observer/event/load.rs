use crate::{
    Result,
    arch::NativeArch,
    elf::{
        ElfHeader, ElfLayout, ElfNoteType, ElfPhdr, NativeElfLayout, find_note, has_dynamic_phdr,
    },
    image::{RawDynamic, StaticExec},
    input::{ElfReader, Path},
    memory::{HostRegion, RegionAccess},
    relocation::RelocationArch,
    tls::TlsResolver,
};
#[cfg(feature = "object")]
use crate::{elf::SectionTable, image::RawObject};
use alloc::borrow::Cow;

/// The headers used to map an ELF input.
pub enum LoadHeaders<'a, L: ElfLayout = NativeElfLayout> {
    /// Program headers for a shared object or executable.
    Program(&'a [ElfPhdr<L>]),
    /// Original section table before the loader adds sections or assigns addresses.
    #[cfg(feature = "object")]
    Object(&'a SectionTable<L>),
}

/// An ELF input with parsed headers, before its contents are mapped.
pub struct BeforeLoadEvent<'a, D: Send + Sync + 'static, L: ElfLayout = NativeElfLayout> {
    reader: &'a dyn ElfReader,
    ehdr: &'a ElfHeader<L>,
    headers: LoadHeaders<'a, L>,
    user_data: &'a mut D,
}

impl<'a, D: Send + Sync + 'static, L: ElfLayout> BeforeLoadEvent<'a, D, L> {
    #[inline]
    pub(crate) const fn new(
        reader: &'a dyn ElfReader,
        ehdr: &'a ElfHeader<L>,
        headers: LoadHeaders<'a, L>,
        user_data: &'a mut D,
    ) -> Self {
        Self {
            reader,
            ehdr,
            headers,
            user_data,
        }
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        self.reader.path()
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

    /// Returns the headers used for this load.
    #[inline]
    pub const fn headers(&self) -> &LoadHeaders<'a, L> {
        &self.headers
    }

    /// Returns the first matching descriptor in `PT_NOTE` segments, or `None`
    /// if absent or loading a relocatable object.
    ///
    /// The descriptor is borrowed from the input when possible and owned otherwise.
    #[inline]
    pub fn find_note(&self, note_type: ElfNoteType<'_>) -> Result<Option<Cow<'a, [u8]>>> {
        match self.headers {
            LoadHeaders::Program(phdrs) => find_note(self.reader, phdrs, note_type),
            #[cfg(feature = "object")]
            LoadHeaders::Object(_) => Ok(None),
        }
    }

    /// Returns whether this image has a `PT_DYNAMIC` segment.
    #[inline]
    pub fn is_dynamic(&self) -> bool {
        match self.headers {
            LoadHeaders::Program(phdrs) => has_dynamic_phdr(phdrs),
            #[cfg(feature = "object")]
            LoadHeaders::Object(_) => false,
        }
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
