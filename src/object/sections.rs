use super::layout::SectionPlacement;
use crate::elf::{ElfLayout, ElfSectionId, ElfSectionType, ElfShdr, NativeElfLayout};
use crate::{Result, input::ElfReader};
use alloc::{boxed::Box, vec::Vec};
use core::ffi::CStr;

/// Object section headers paired with their section-name string table and
/// optional layout metadata.
pub struct ObjectSections<L: ElfLayout = NativeElfLayout> {
    shdrs: Vec<ElfShdr<L>>,
    shstrtab: Vec<u8>,
    section_mapped: Option<Box<[bool]>>,
}

impl<L: ElfLayout> ObjectSections<L> {
    #[inline]
    pub(crate) fn new(shdrs: Vec<ElfShdr<L>>, shstrtab: Vec<u8>) -> Self {
        Self {
            shdrs,
            shstrtab,
            section_mapped: None,
        }
    }

    /// Returns all object section headers.
    #[inline]
    pub fn headers(&self) -> &[ElfShdr<L>] {
        &self.shdrs
    }

    #[inline]
    pub(crate) fn headers_mut(&mut self) -> &mut [ElfShdr<L>] {
        &mut self.shdrs
    }

    /// Returns one section header by section id.
    #[inline]
    pub fn section(&self, id: ElfSectionId) -> &ElfShdr<L> {
        &self.shdrs[id.index()]
    }

    pub(crate) fn push_section(&mut self, name: &str, mut shdr: ElfShdr<L>) -> ElfSectionId {
        let name_offset = self.shstrtab.len();
        self.shstrtab.extend_from_slice(name.as_bytes());
        self.shstrtab.push(0);
        shdr.set_sh_name(name_offset as u32);

        let id = ElfSectionId::new(self.shdrs.len());
        self.shdrs.push(shdr);
        id
    }

    #[inline]
    pub(crate) fn set_layout_metadata(&mut self, placements: &[SectionPlacement]) {
        debug_assert_eq!(placements.len(), self.shdrs.len());
        self.section_mapped = Some(
            placements
                .iter()
                .copied()
                .map(|placement| !matches!(placement, SectionPlacement::Skip))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
    }

    #[inline]
    pub(crate) fn section_is_mapped(&self, id: ElfSectionId) -> bool {
        self.section_mapped
            .as_ref()
            .is_some_and(|mapped| mapped.get(id.index()) == Some(&true))
    }

    /// Iterates mapped (target section, relocation section) pairs in ELF order.
    pub fn relocation_sections(&self) -> impl Iterator<Item = (&ElfShdr<L>, &ElfShdr<L>)> {
        self.shdrs.iter().enumerate().filter_map(|(index, rel)| {
            if !matches!(
                rel.section_type(),
                ElfSectionType::REL | ElfSectionType::RELA
            ) {
                return None;
            }
            let target = ElfSectionId::new(rel.sh_info() as usize);
            (self.section_is_mapped(ElfSectionId::new(index)) && self.section_is_mapped(target))
                .then(|| (self.section(target), rel))
        })
    }

    /// Returns the raw section-name string table.
    #[inline]
    pub fn name_table(&self) -> &[u8] {
        &self.shstrtab
    }

    /// Returns the NUL-terminated name for one section.
    #[inline]
    pub fn section_name(&self, id: ElfSectionId) -> &CStr {
        let shdr = self.section(id);
        let bytes = &self.shstrtab[shdr.sh_name() as usize..];
        CStr::from_bytes_until_nul(bytes).expect("validated section name must be NUL-terminated")
    }

    /// Finds a section by exact UTF-8 name.
    #[inline]
    pub fn find_section(&self, name: &str) -> Option<ElfSectionId> {
        self.shdrs.iter().enumerate().find_map(|(index, _)| {
            let id = ElfSectionId::new(index);
            (self.section_name(id).to_bytes() == name.as_bytes()).then_some(id)
        })
    }

    /// Borrows a section's file-backed contents from this object's reader.
    ///
    /// Returns `Ok(None)` when the reader cannot provide a borrowed view.
    /// `SHT_NOBITS` and zero-sized sections return `Ok(Some(&[]))`.
    pub fn borrow_section_bytes<'a>(
        &self,
        reader: &'a dyn ElfReader,
        id: ElfSectionId,
    ) -> Result<Option<&'a [u8]>> {
        let Some((offset, len)) = self.section_content_range(id) else {
            return Ok(Some(&[]));
        };
        reader.borrow_bytes(offset, len)
    }

    /// Reads a section's file-backed contents from this object's reader, borrowing
    /// when possible and otherwise reusing `scratch`.
    pub fn read_section_bytes<'a>(
        &self,
        reader: &'a dyn ElfReader,
        id: ElfSectionId,
        scratch: &'a mut Vec<u8>,
    ) -> Result<&'a [u8]> {
        let Some((offset, len)) = self.section_content_range(id) else {
            return Ok(&[]);
        };
        if let Some(bytes) = reader.borrow_bytes(offset, len)? {
            return Ok(bytes);
        }
        scratch.resize(len, 0);
        reader.read(scratch, offset)?;
        Ok(scratch)
    }

    fn section_content_range(&self, id: ElfSectionId) -> Option<(usize, usize)> {
        let shdr = self.section(id);
        let len = shdr.sh_size();
        if len == 0 || shdr.section_type() == ElfSectionType::NOBITS {
            return None;
        }
        Some((shdr.sh_offset(), len))
    }
}
