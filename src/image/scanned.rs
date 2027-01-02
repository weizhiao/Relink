//! ELF headers, sections, and dependency metadata available before mapping.

use crate::{
    DynamicError, PhdrError, Result,
    arch::NativeArch,
    elf::{
        ElfDyn, ElfDynamicTag, ElfHeader, ElfLayout, ElfNoteType, ElfPhdr, ElfProgramType,
        SectionTable, find_note, parse_dynamic_entries,
    },
    image::{ModuleSearch, SearchPathPool},
    input::{ElfReader, ElfReaderExt, ModulePath, ModuleSourceId, Path},
    os::{PageSize, SpaceLayout},
    relocation::RelocationArch,
    segment::program::parse_segments,
};
use alloc::{borrow::Cow, boxed::Box, vec::Vec};
use core::{ffi::CStr, fmt, ops::Range};

fn string_range(bytes: &[u8], offset: usize) -> Option<Range<usize>> {
    let string = CStr::from_bytes_until_nul(bytes.get(offset..)?).ok()?;
    Some(offset..offset + string.to_bytes().len())
}

struct DynamicScanParts {
    strtab: Box<[u8]>,
    needed_libs: Box<[Range<usize>]>,
    soname: Option<Range<usize>>,
    rpath: Option<Range<usize>>,
    runpath: Option<Range<usize>>,
}

impl DynamicScanParts {
    fn read<Arch: RelocationArch>(
        object: &dyn ElfReader,
        phdrs: &[ElfPhdr<Arch::Layout>],
    ) -> Result<Option<Self>> {
        let Some(dynamic) = phdrs
            .iter()
            .find(|header| header.program_type() == ElfProgramType::DYNAMIC)
        else {
            return Ok(None);
        };
        let count = ElfDyn::<Arch::Layout>::entry_count(dynamic.p_filesz())?;
        let entries = object.read_to_vec::<ElfDyn<Arch::Layout>>(dynamic.p_offset(), count)?;
        let parsed = parse_dynamic_entries::<Arch>(&entries)?;
        let (strtab_vaddr, strtab_size) = parsed.strtab()?;
        let offset = vaddr_to_file_offset(phdrs, strtab_vaddr, strtab_size)?;
        let strtab = object.read_to_vec::<u8>(offset, strtab_size)?;
        let string = |offset| {
            string_range(&strtab, offset).ok_or_else(|| {
                DynamicError::malformed_table(ElfDynamicTag::STRTAB, "invalid string reference")
            })
        };
        let needed_libs = parsed
            .needed_libs
            .into_iter()
            .map(|offset| string(offset.get()))
            .collect::<core::result::Result<_, _>>()?;
        let soname = parsed
            .soname_off
            .map(|offset| string(offset.get()))
            .transpose()?;
        let rpath = parsed.rpath_off.map(string).transpose()?;
        let runpath = parsed.runpath_off.map(string).transpose()?;

        Ok(Some(Self {
            strtab: strtab.into_boxed_slice(),
            needed_libs,
            soname,
            rpath,
            runpath,
        }))
    }
}

/// Finds the file offset of a virtual range backed by a single PT_LOAD segment.
fn vaddr_to_file_offset<L: ElfLayout>(
    phdrs: &[ElfPhdr<L>],
    vaddr: usize,
    len: usize,
) -> Result<usize> {
    let end = vaddr
        .checked_add(len)
        .ok_or(DynamicError::AddressOverflow)?;
    for load in phdrs
        .iter()
        .filter(|p| p.program_type() == ElfProgramType::LOAD)
    {
        let start = load.p_vaddr().get();
        let file_backed_end = start
            .checked_add(load.p_filesz())
            .ok_or(DynamicError::AddressOverflow)?;
        if start <= vaddr && end <= file_backed_end {
            return load
                .p_offset()
                .checked_add(vaddr - start)
                .ok_or_else(|| DynamicError::AddressOverflow.into());
        }
    }
    Err(PhdrError::malformed("virtual range is outside file-backed PT_LOAD segments").into())
}

/// A dynamic ELF image that has been parsed but not yet mapped into memory.
pub struct ScannedDynamic<Arch: RelocationArch = NativeArch> {
    source_id: ModuleSourceId,
    search: ModuleSearch,
    metadata: ScannedMetadata<Arch>,
    strtab: Box<[u8]>,
    needed_libs: Box<[Range<usize>]>,
}

/// A static executable that has been parsed but not yet mapped into memory.
pub struct ScannedExec<Arch: RelocationArch = NativeArch> {
    metadata: ScannedMetadata<Arch>,
}

struct ScannedMetadata<Arch: RelocationArch> {
    mapping: ScannedLoadParts<Arch>,
    interp: Option<Box<[u8]>>,
    section_table: Option<SectionTable<Arch::Layout>>,
}

/// A scanned ELF image classified by the presence of `PT_DYNAMIC`.
///
/// Read headers, sections, and the interpreter directly on the scan result.
/// Match [`Self::Dynamic`] to inspect dependencies and search paths.
#[derive(Debug)]
pub enum ScannedElf<Arch: RelocationArch = NativeArch> {
    /// An image with `PT_DYNAMIC` metadata.
    Dynamic(ScannedDynamic<Arch>),
    /// An executable without `PT_DYNAMIC` metadata.
    StaticExec(ScannedExec<Arch>),
}

pub(crate) struct ScannedLoadParts<Arch: RelocationArch = NativeArch> {
    pub(crate) ehdr: ElfHeader<Arch::Layout>,
    pub(crate) phdrs: Box<[ElfPhdr<Arch::Layout>]>,
    pub(crate) reader: Box<dyn ElfReader + 'static>,
}

impl<Arch: RelocationArch> fmt::Debug for ScannedDynamic<Arch> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScannedDynamic")
            .field("path", &self.path())
            .field("soname", &self.search().soname())
            .field("needed_libs", &self.needed_libs().collect::<Vec<_>>())
            .field(
                "sections",
                &self.sections().map_or(0, |table| table.headers().len()),
            )
            .finish()
    }
}

impl<Arch: RelocationArch> fmt::Debug for ScannedExec<Arch> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScannedExec")
            .field("path", &self.path())
            .field(
                "sections",
                &self.sections().map_or(0, |table| table.headers().len()),
            )
            .finish()
    }
}

// Keep the same inherent accessors on both variants and the enum.
macro_rules! scanned_accessors {
    () => {
        /// Returns the image identity used for diagnostics.
        #[inline]
        pub fn name(&self) -> &[u8] {
            self.path().file_name()
        }

        /// Borrows the original input for [`ElfSection::read_bytes`](crate::elf::ElfSection::read_bytes).
        #[inline]
        pub fn reader(&self) -> &dyn ElfReader {
            self.metadata().mapping.reader.as_ref()
        }

        /// Returns the parsed ELF header.
        #[inline]
        pub fn ehdr(&self) -> &ElfHeader<Arch::Layout> {
            &self.metadata().mapping.ehdr
        }

        /// Returns the parsed program headers.
        #[inline]
        pub fn phdrs(&self) -> &[ElfPhdr<Arch::Layout>] {
            &self.metadata().mapping.phdrs
        }

        /// Returns the first matching descriptor in `PT_NOTE` segments, or `None` if absent.
        ///
        /// The descriptor is borrowed from the input when possible and owned otherwise.
        #[inline]
        pub fn find_note(&self, note_type: ElfNoteType<'_>) -> Result<Option<Cow<'_, [u8]>>> {
            find_note(self.reader(), self.phdrs(), note_type)
        }

        /// Returns the mapping size and alignment for all `PT_LOAD` segments, including gaps.
        ///
        /// Use the target mapper's [page size](crate::os::Mmap::page_size).
        /// The layout precedes any transparent huge-page alignment adjustments.
        #[inline]
        pub fn mapping_layout(&self, page_size: PageSize) -> Result<SpaceLayout> {
            parse_segments(
                self.phdrs(),
                self.ehdr().is_dylib(),
                page_size.bytes(),
                Some(self.reader().len()),
            )
        }

        /// Returns the bytes of the interpreter path, excluding the NUL terminator.
        #[inline]
        pub fn interp(&self) -> Option<&[u8]> {
            self.metadata().interp.as_deref()
        }

        /// Returns the section table, or `None` if the image has no section headers.
        #[inline]
        pub fn sections(&self) -> Option<&SectionTable<Arch::Layout>> {
            self.metadata().section_table.as_ref()
        }
    };
}

impl<Arch: RelocationArch> ScannedElf<Arch> {
    scanned_accessors!();

    fn metadata(&self) -> &ScannedMetadata<Arch> {
        match self {
            Self::Dynamic(image) => &image.metadata,
            Self::StaticExec(image) => &image.metadata,
        }
    }

    pub(crate) fn into_load_parts(self) -> ScannedLoadParts<Arch> {
        match self {
            Self::Dynamic(image) => image.metadata.mapping,
            Self::StaticExec(image) => image.metadata.mapping,
        }
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        match self {
            Self::Dynamic(image) => image.path(),
            Self::StaticExec(image) => image.path(),
        }
    }

    pub(crate) fn from_mapping(
        mapping: ScannedLoadParts<Arch>,
        search_paths: Option<&mut SearchPathPool>,
    ) -> Result<Self> {
        let reader = mapping.reader.as_ref();
        let interp = read_interp(reader, &mapping.phdrs)?;
        let dynamic = DynamicScanParts::read::<Arch>(reader, &mapping.phdrs)?;
        let section_table = SectionTable::read(reader, &mapping.ehdr)?;
        let metadata = ScannedMetadata {
            mapping,
            interp,
            section_table,
        };
        let Some(dynamic) = dynamic else {
            return Ok(Self::StaticExec(ScannedExec { metadata }));
        };
        let reader = metadata.mapping.reader.as_ref();
        let source_id = reader.source_id();
        let DynamicScanParts {
            strtab,
            needed_libs,
            soname,
            rpath,
            runpath,
        } = dynamic;
        let soname = soname.map(|range| &strtab[range]);
        let runpath = runpath.map(|range| &strtab[range]);
        let rpath = rpath.map(|range| &strtab[range]);
        let path =
            ModulePath::try_from(reader.path()).map_err(|_| crate::IoError::NullByteInPath)?;
        let search = match search_paths {
            Some(paths) => paths.module_search(path, soname, runpath, rpath),
            None => ModuleSearch::from_dynamic(path, soname, runpath, rpath),
        };
        Ok(Self::Dynamic(ScannedDynamic {
            source_id,
            search,
            metadata,
            strtab,
            needed_libs,
        }))
    }
}

impl<Arch: RelocationArch> ScannedDynamic<Arch> {
    scanned_accessors!();

    fn metadata(&self) -> &ScannedMetadata<Arch> {
        &self.metadata
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        self.search.path()
    }

    /// Returns the stable identity of this scanned source.
    #[inline]
    pub const fn source_id(&self) -> ModuleSourceId {
        self.source_id
    }

    /// Returns expanded module search metadata.
    #[inline]
    pub fn search(&self) -> &ModuleSearch {
        &self.search
    }

    /// Iterates over the `DT_NEEDED` entries.
    #[inline]
    pub fn needed_libs(&self) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        self.needed_libs
            .iter()
            .map(|range| &self.strtab[range.clone()])
    }
}

impl<Arch: RelocationArch> ScannedExec<Arch> {
    scanned_accessors!();

    fn metadata(&self) -> &ScannedMetadata<Arch> {
        &self.metadata
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        self.reader().path()
    }
}

fn read_interp<L: ElfLayout>(
    object: &dyn ElfReader,
    phdrs: &[ElfPhdr<L>],
) -> Result<Option<Box<[u8]>>> {
    let Some(interp) = phdrs
        .iter()
        .find(|phdr| phdr.program_type() == ElfProgramType::INTERP)
    else {
        return Ok(None);
    };

    let mut bytes = object.read_to_vec(interp.p_offset(), interp.p_filesz())?;
    let len = crate::elf::parse_interp(&bytes)?.len();
    bytes.truncate(len);
    Ok(Some(bytes.into_boxed_slice()))
}
