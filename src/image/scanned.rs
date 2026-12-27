//! ELF headers, sections, and dependency metadata available before mapping.

use crate::{
    DynamicError, PhdrError, Result, ShdrError,
    arch::NativeArch,
    elf::{
        ElfDyn, ElfDynamicTag, ElfHeader, ElfLayout, ElfPhdr, ElfProgramType, ElfSection,
        ElfSectionId, ElfSectionType, ElfShdr, NativeElfLayout, parse_dynamic_entries,
    },
    image::{ModuleSearch, SearchPathPool},
    input::{ElfReader, ElfReaderExt, ModulePath, ModuleSourceId, Path},
    relocation::RelocationArch,
};
use alloc::{boxed::Box, vec::Vec};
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
    fn new<Arch: RelocationArch>(
        object: &dyn ElfReader,
        phdrs: &[ElfPhdr<Arch::Layout>],
    ) -> Result<Self> {
        let dynamic = phdrs
            .iter()
            .find(|header| header.program_type() == ElfProgramType::DYNAMIC)
            .ok_or(PhdrError::MissingDynamicSection)?;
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

        Ok(Self {
            strtab: strtab.into_boxed_slice(),
            needed_libs,
            soname,
            rpath,
            runpath,
        })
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
            let offset = load
                .p_offset()
                .checked_add(vaddr - start)
                .ok_or(DynamicError::AddressOverflow)?;
            offset
                .checked_add(len)
                .ok_or(DynamicError::AddressOverflow)?;
            return Ok(offset);
        }
    }
    Err(PhdrError::malformed("virtual range is outside file-backed PT_LOAD segments").into())
}

struct SectionTable<L: ElfLayout = NativeElfLayout> {
    sections: Box<[ElfShdr<L>]>,
    shstrtab: Box<[u8]>,
}

impl<L: ElfLayout> SectionTable<L> {
    fn new(object: &dyn ElfReader, ehdr: &ElfHeader<L>) -> Result<Option<Self>> {
        if ehdr.e_shnum() == 0 {
            return Ok(None);
        }

        let Some((start, _)) = ehdr.checked_shdr_layout(object.len())? else {
            return Ok(None);
        };

        let shdrs = object.read_to_vec::<ElfShdr<L>>(start, ehdr.e_shnum())?;
        let mut name_table = ehdr.e_shstrndx();
        if name_table == usize::from(elf::abi::SHN_XINDEX) {
            name_table = shdrs[0].sh_link() as usize;
        }
        let shstrtab = match name_table {
            0 => Vec::new(),
            index => {
                let shdr = shdrs
                    .get(index)
                    .filter(|shdr| shdr.section_type() == ElfSectionType::STRTAB)
                    .ok_or_else(|| ShdrError::malformed("invalid section name table"))?;
                object.read_to_vec(shdr.sh_offset(), shdr.sh_size())?
            }
        };
        // Offset zero means no name. Every other offset needs a NUL at or after it.
        let last_nul = shstrtab.iter().rposition(|&byte| byte == 0).unwrap_or(0);
        if shdrs
            .iter()
            .any(|header| header.sh_name() as usize > last_nul)
        {
            return Err(ShdrError::malformed("invalid section name").into());
        }

        Ok(Some(Self {
            sections: shdrs.into_boxed_slice(),
            shstrtab: shstrtab.into_boxed_slice(),
        }))
    }

    fn iter(table: Option<&Self>) -> impl ExactSizeIterator<Item = ElfSection<'_, L>> {
        match table {
            Some(table) => ElfSection::iter(&table.sections, &table.shstrtab),
            None => ElfSection::iter(&[], &[]),
        }
    }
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
            .field("sections", &self.sections().len())
            .finish()
    }
}

impl<Arch: RelocationArch> fmt::Debug for ScannedExec<Arch> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScannedExec")
            .field("path", &self.path())
            .field("sections", &self.sections().len())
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

        /// Borrows the original input for [`ElfSection::read_bytes`].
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

        /// Returns the bytes of the interpreter path, excluding the NUL terminator.
        #[inline]
        pub fn interp(&self) -> Option<&[u8]> {
            self.metadata().interp.as_deref()
        }

        /// Returns the raw ELF section headers, when the section table is usable.
        #[inline]
        pub fn section_headers(&self) -> Option<&[ElfShdr<Arch::Layout>]> {
            self.metadata()
                .section_table
                .as_ref()
                .map(|table| table.sections.as_ref())
        }

        /// Returns one scanned section by id.
        #[inline]
        pub fn section(&self, id: ElfSectionId) -> Option<ElfSection<'_, Arch::Layout>> {
            self.sections().nth(id.index())
        }

        /// Iterates over all scanned sections together with stable ids.
        #[inline]
        pub fn sections(&self) -> impl ExactSizeIterator<Item = ElfSection<'_, Arch::Layout>> {
            SectionTable::iter(self.metadata().section_table.as_ref())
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
        let dynamic = crate::elf::has_dynamic_phdr(&mapping.phdrs)
            .then(|| DynamicScanParts::new::<Arch>(reader, &mapping.phdrs))
            .transpose()?;
        let section_table = SectionTable::new(reader, &mapping.ehdr)?;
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
