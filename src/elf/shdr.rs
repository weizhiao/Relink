//! ELF sections and section headers.

use super::{
    ElfHeader,
    layout::{ElfLayout, NativeElfLayout},
    raw::ElfShdrRaw,
    symbol::ElfSectionIndex,
};
use crate::{
    IoError, Result, ShdrError,
    input::{ElfReader, ElfReaderExt, check_read_range},
};
use alloc::vec::Vec;
use bitflags::bitflags;
use core::fmt::{self, Display};
use elf::abi::*;

/// Semantic wrapper for the ELF `sh_type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ElfSectionType(u32);

impl ElfSectionType {
    /// `SHT_NULL`: inactive section header.
    pub const NULL: Self = Self(SHT_NULL);
    /// `SHT_PROGBITS`: program-defined data.
    pub const PROGBITS: Self = Self(SHT_PROGBITS);
    /// `SHT_SYMTAB`: full symbol table.
    pub const SYMTAB: Self = Self(SHT_SYMTAB);
    /// `SHT_STRTAB`: string table.
    pub const STRTAB: Self = Self(SHT_STRTAB);
    /// `SHT_RELA`: explicit-addend relocation section.
    pub const RELA: Self = Self(SHT_RELA);
    /// `SHT_HASH`: System V symbol hash table.
    pub const HASH: Self = Self(SHT_HASH);
    /// `SHT_DYNAMIC`: dynamic section.
    pub const DYNAMIC: Self = Self(SHT_DYNAMIC);
    /// `SHT_NOTE`: note section.
    pub const NOTE: Self = Self(SHT_NOTE);
    /// `SHT_NOBITS`: allocated data with no file bytes.
    pub const NOBITS: Self = Self(SHT_NOBITS);
    /// `SHT_REL`: implicit-addend relocation section.
    pub const REL: Self = Self(SHT_REL);
    /// `SHT_SHLIB`: reserved section type.
    pub const SHLIB: Self = Self(SHT_SHLIB);
    /// `SHT_DYNSYM`: dynamic symbol table.
    pub const DYNSYM: Self = Self(SHT_DYNSYM);
    /// `SHT_INIT_ARRAY`: initialization function array.
    pub const INIT_ARRAY: Self = Self(SHT_INIT_ARRAY);
    /// `SHT_FINI_ARRAY`: finalization function array.
    pub const FINI_ARRAY: Self = Self(SHT_FINI_ARRAY);
    /// `SHT_PREINIT_ARRAY`: pre-initialization function array.
    pub const PREINIT_ARRAY: Self = Self(SHT_PREINIT_ARRAY);
    /// `SHT_GROUP`: section group.
    pub const GROUP: Self = Self(SHT_GROUP);
    /// `SHT_SYMTAB_SHNDX`: extended symbol section indices.
    pub const SYMTAB_SHNDX: Self = Self(SHT_SYMTAB_SHNDX);

    /// Creates a section type wrapper from a raw `sh_type` value.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw `sh_type` value.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl From<u32> for ElfSectionType {
    #[inline]
    fn from(value: u32) -> Self {
        Self::new(value)
    }
}

impl From<ElfSectionType> for u32 {
    #[inline]
    fn from(value: ElfSectionType) -> Self {
        value.raw()
    }
}

impl Display for ElfSectionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            SHT_NULL => f.write_str("SHT_NULL"),
            SHT_PROGBITS => f.write_str("SHT_PROGBITS"),
            SHT_SYMTAB => f.write_str("SHT_SYMTAB"),
            SHT_STRTAB => f.write_str("SHT_STRTAB"),
            SHT_RELA => f.write_str("SHT_RELA"),
            SHT_HASH => f.write_str("SHT_HASH"),
            SHT_DYNAMIC => f.write_str("SHT_DYNAMIC"),
            SHT_NOTE => f.write_str("SHT_NOTE"),
            SHT_NOBITS => f.write_str("SHT_NOBITS"),
            SHT_REL => f.write_str("SHT_REL"),
            SHT_SHLIB => f.write_str("SHT_SHLIB"),
            SHT_DYNSYM => f.write_str("SHT_DYNSYM"),
            SHT_INIT_ARRAY => f.write_str("SHT_INIT_ARRAY"),
            SHT_FINI_ARRAY => f.write_str("SHT_FINI_ARRAY"),
            SHT_PREINIT_ARRAY => f.write_str("SHT_PREINIT_ARRAY"),
            SHT_GROUP => f.write_str("SHT_GROUP"),
            SHT_SYMTAB_SHNDX => f.write_str("SHT_SYMTAB_SHNDX"),
            raw => write!(f, "unknown ELF section type {raw}"),
        }
    }
}

bitflags! {
    /// Bitflags wrapper for the ELF `sh_flags` field.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ElfSectionFlags: u64 {
        /// Section is writable at runtime.
        const WRITE = SHF_WRITE as u64;
        /// Section occupies memory at runtime.
        const ALLOC = SHF_ALLOC as u64;
        /// Section contains executable instructions.
        const EXECINSTR = SHF_EXECINSTR as u64;
        /// Section contains thread-local storage.
        const TLS = SHF_TLS as u64;
    }
}

/// Stable identifier for a real section-header table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct ElfSectionId(usize);

impl ElfSectionId {
    /// Creates a section id from a zero-based section-header table index.
    #[inline]
    pub const fn new(index: usize) -> Self {
        Self(index)
    }

    /// Returns the zero-based section-header table index.
    #[inline]
    pub const fn index(self) -> usize {
        self.0
    }

    /// Converts a symbol `st_shndx` value into a section id when it names a
    /// real section-header table entry.
    #[inline]
    pub const fn from_symbol_shndx(index: ElfSectionIndex) -> Option<Self> {
        if index.is_undef() || index.is_abs() || index.is_common() || index.is_xindex() {
            None
        } else {
            Some(Self::new(index.index()))
        }
    }
}

impl Display for ElfSectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ELF section {}", self.0)
    }
}

/// Section headers and names in ELF table order.
///
/// Scanned images expose the original table. Relocatable objects also include
/// any sections added by the loader and retain headers for skipped sections.
pub struct SectionTable<L: ElfLayout = NativeElfLayout> {
    headers: Vec<ElfShdr<L>>,
    shstrtab: Vec<u8>,
}

impl<L: ElfLayout> SectionTable<L> {
    pub(crate) fn read(reader: &dyn ElfReader, ehdr: &ElfHeader<L>) -> Result<Option<Self>> {
        if ehdr.e_shnum() == 0 {
            return Ok(None);
        }
        let Some((start, _)) = ehdr.checked_shdr_layout(reader.len())? else {
            return Ok(None);
        };
        let headers = reader.read_to_vec(start, ehdr.e_shnum())?;
        let shstrtab = Self::read_shstrtab(reader, ehdr.e_shstrndx(), &headers)?;
        Ok(Some(Self { headers, shstrtab }))
    }

    fn read_shstrtab(
        reader: &dyn ElfReader,
        mut index: usize,
        headers: &[ElfShdr<L>],
    ) -> Result<Vec<u8>> {
        if index == usize::from(SHN_XINDEX) {
            index = headers[0].sh_link() as usize;
        }
        if index == 0 {
            return Ok(Vec::new());
        }
        let header = headers
            .get(index)
            .ok_or_else(|| ShdrError::malformed("e_shstrndx is out of range"))?;
        reader.read_to_vec(header.sh_offset(), header.sh_size())
    }

    #[cfg(feature = "object")]
    pub(crate) fn has_name_table(&self) -> bool {
        !self.shstrtab.is_empty()
    }

    /// Returns the raw headers in section ID order.
    #[inline]
    pub fn headers(&self) -> &[ElfShdr<L>] {
        &self.headers
    }

    /// Iterates over sections with their IDs and names.
    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = ElfSection<'_, L>> {
        self.headers
            .iter()
            .enumerate()
            .map(|(index, header)| ElfSection {
                id: ElfSectionId::new(index),
                header,
                shstrtab: &self.shstrtab,
            })
    }

    /// Returns the section with this ID, or `None` if the ID is out of bounds.
    #[inline]
    pub fn get(&self, id: ElfSectionId) -> Option<ElfSection<'_, L>> {
        self.iter().nth(id.index())
    }

    /// Finds the first section with this exact name. Omit the trailing NUL.
    ///
    /// # Panics
    /// Panics if [`ElfSection::name`] encounters a malformed name during the search.
    #[inline]
    pub fn find(&self, name: impl AsRef<[u8]>) -> Option<ElfSection<'_, L>> {
        let name = name.as_ref();
        self.iter().find(|section| section.name() == name)
    }

    #[cfg(feature = "object")]
    pub(crate) fn headers_mut(&mut self) -> &mut [ElfShdr<L>] {
        &mut self.headers
    }

    #[cfg(feature = "object")]
    pub(crate) fn push_section(
        &mut self,
        name: &str,
        mut header: ElfShdr<L>,
    ) -> Result<ElfSectionId> {
        let offset = u32::try_from(self.shstrtab.len())
            .map_err(|_| ShdrError::malformed("section name offset exceeds u32"))?;
        self.shstrtab.extend_from_slice(name.as_bytes());
        self.shstrtab.push(0);
        header.set_sh_name(offset);

        let id = ElfSectionId::new(self.headers.len());
        self.headers.push(header);
        Ok(id)
    }
}

/// A borrowed section from a scanned image or relocatable object.
pub struct ElfSection<'a, L: ElfLayout = NativeElfLayout> {
    id: ElfSectionId,
    header: &'a ElfShdr<L>,
    shstrtab: &'a [u8],
}

impl<L: ElfLayout> Copy for ElfSection<'_, L> {}

impl<L: ElfLayout> Clone for ElfSection<'_, L> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, L: ElfLayout> ElfSection<'a, L> {
    /// Returns the section's ID in its table.
    #[inline]
    pub const fn id(&self) -> ElfSectionId {
        self.id
    }

    /// Returns the name without its trailing NUL, or an empty slice for an unnamed section.
    ///
    /// # Panics
    /// Panics if a nonzero `sh_name` is out of bounds or the name lacks a terminating NUL.
    #[inline]
    pub fn name(&self) -> &'a [u8] {
        let offset = self.header.sh_name() as usize;
        if offset == 0 {
            return &[];
        }
        core::ffi::CStr::from_bytes_until_nul(&self.shstrtab[offset..])
            .expect("section name must be NUL-terminated")
            .to_bytes()
    }

    /// Returns the underlying section header.
    #[inline]
    pub const fn header(&self) -> &'a ElfShdr<L> {
        self.header
    }

    /// Reads the section's file contents from the original ELF reader.
    ///
    /// Borrows bytes when possible, otherwise reuses `scratch`. Empty and
    /// `SHT_NOBITS` sections return an empty slice.
    pub fn read_bytes<'r>(
        &self,
        reader: &'r dyn ElfReader,
        scratch: &'r mut Vec<u8>,
    ) -> Result<&'r [u8]> {
        let len = self.header.sh_size();
        if len == 0 || self.header.section_type() == ElfSectionType::NOBITS {
            return Ok(&[]);
        }
        let offset = self.header.sh_offset();
        if let Some(bytes) = reader.borrow_bytes(offset, len)? {
            return Ok(bytes);
        }
        check_read_range(offset, len, reader.len())?;
        scratch
            .try_reserve(len.saturating_sub(scratch.len()))
            .map_err(|_| IoError::OutOfMemory)?;
        scratch.resize(len, 0);
        reader.read(scratch, offset)?;
        Ok(scratch)
    }
}

impl<L: ElfLayout> fmt::Debug for ElfSection<'_, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElfSection")
            .field("id", &self.id)
            .field("name", &self.name())
            .field("type", &self.header.section_type())
            .field("size", &self.header.sh_size())
            .field("align", &self.header.sh_addralign())
            .finish()
    }
}

/// ELF section header describing sections of the ELF file.
#[derive(Debug)]
#[repr(transparent)]
pub struct ElfShdr<L: ElfLayout = NativeElfLayout> {
    shdr: L::Shdr,
}

impl<L: ElfLayout> ElfShdr<L> {
    /// Returns the parsed ELF section type of this header.
    #[inline]
    pub fn section_type(&self) -> ElfSectionType {
        ElfSectionType::new(self.shdr.sh_type())
    }

    /// Returns the section name index (`sh_name`) field.
    #[inline]
    pub fn sh_name(&self) -> u32 {
        self.shdr.sh_name()
    }

    /// Returns the parsed ELF section flags of this header.
    #[inline]
    pub fn flags(&self) -> ElfSectionFlags {
        ElfSectionFlags::from_bits_retain(self.shdr.sh_flags())
    }

    /// Returns the section address (`sh_addr`) as a native-sized value.
    #[inline]
    pub fn sh_addr(&self) -> usize {
        self.shdr.sh_addr()
    }

    /// Returns the section file offset (`sh_offset`) as a native-sized value.
    #[inline]
    pub fn sh_offset(&self) -> usize {
        self.shdr.sh_offset()
    }

    /// Returns the section size (`sh_size`) as a native-sized value.
    #[inline]
    pub fn sh_size(&self) -> usize {
        self.shdr.sh_size()
    }

    /// Returns the section link (`sh_link`) field.
    #[inline]
    pub fn sh_link(&self) -> u32 {
        self.shdr.sh_link()
    }

    /// Returns the section info (`sh_info`) field.
    #[inline]
    pub fn sh_info(&self) -> u32 {
        self.shdr.sh_info()
    }

    /// Returns the section alignment (`sh_addralign`) as a native-sized value.
    #[inline]
    pub fn sh_addralign(&self) -> usize {
        self.shdr.sh_addralign()
    }

    /// Returns the section entry size (`sh_entsize`) as a native-sized value.
    #[inline]
    pub fn sh_entsize(&self) -> usize {
        self.shdr.sh_entsize()
    }

    /// Updates the section name index (`sh_name`) field.
    #[inline]
    pub fn set_sh_name(&mut self, name: u32) {
        self.shdr.set_sh_name(name);
    }

    /// Updates the section type (`sh_type`) field.
    #[inline]
    pub fn set_section_type(&mut self, ty: ElfSectionType) {
        self.shdr.set_sh_type(ty.raw());
    }

    /// Updates the section flags (`sh_flags`) field.
    #[inline]
    pub fn set_flags(&mut self, flags: ElfSectionFlags) {
        self.shdr.set_sh_flags(flags.bits());
    }

    /// Updates the section address (`sh_addr`) field.
    #[inline]
    pub fn set_sh_addr(&mut self, addr: usize) {
        self.shdr.set_sh_addr(addr);
    }

    /// Adds an offset to the section address (`sh_addr`) field.
    #[inline]
    pub fn add_sh_addr(&mut self, delta: usize) {
        self.shdr.add_sh_addr(delta);
    }

    /// Updates the section file offset (`sh_offset`) field.
    #[inline]
    pub fn set_sh_offset(&mut self, offset: usize) {
        self.shdr.set_sh_offset(offset);
    }

    /// Updates the section size (`sh_size`) field.
    #[inline]
    pub fn set_sh_size(&mut self, size: usize) {
        self.shdr.set_sh_size(size);
    }

    /// Updates the section link (`sh_link`) field.
    #[inline]
    pub fn set_sh_link(&mut self, link: u32) {
        self.shdr.set_sh_link(link);
    }

    /// Updates the section info (`sh_info`) field.
    #[inline]
    pub fn set_sh_info(&mut self, info: u32) {
        self.shdr.set_sh_info(info);
    }

    /// Updates the section alignment (`sh_addralign`) field.
    #[inline]
    pub fn set_sh_addralign(&mut self, addralign: usize) {
        self.shdr.set_sh_addralign(addralign);
    }

    /// Updates the section entry size (`sh_entsize`) field.
    #[inline]
    pub fn set_sh_entsize(&mut self, entsize: usize) {
        self.shdr.set_sh_entsize(entsize);
    }

    /// Builds a loader-owned, zero-filled relocation slot section.
    #[cfg(feature = "object")]
    pub(crate) fn nobits(
        flags: ElfSectionFlags,
        size: usize,
        alignment: usize,
        entry_size: usize,
    ) -> Self {
        let mut shdr: L::Shdr = unsafe { core::mem::zeroed() };
        shdr.set_sh_type(ElfSectionType::NOBITS.raw());
        shdr.set_sh_flags(flags.bits());
        shdr.set_sh_size(size);
        shdr.set_sh_addralign(alignment);
        shdr.set_sh_entsize(entry_size);
        Self { shdr }
    }
}
