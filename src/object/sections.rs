use super::SectionLifetime;
use crate::elf::{ElfLayout, ElfSection, ElfSectionId, ElfSectionType, ElfShdr, NativeElfLayout};
use alloc::{boxed::Box, vec::Vec};

/// Sections of a relocatable object, including any added by the loader.
/// Use [`Self::mapped`] to check whether a section has a runtime address.
pub struct ObjectSections<L: ElfLayout = NativeElfLayout> {
    shdrs: Vec<ElfShdr<L>>,
    shstrtab: Vec<u8>,
    lifetimes: Box<[Option<SectionLifetime>]>,
}

impl<L: ElfLayout> ObjectSections<L> {
    #[inline]
    pub(super) fn new(shdrs: Vec<ElfShdr<L>>, shstrtab: Vec<u8>) -> Self {
        Self {
            shdrs,
            shstrtab,
            lifetimes: Box::default(),
        }
    }

    #[inline]
    pub(super) fn headers(&self) -> &[ElfShdr<L>] {
        &self.shdrs
    }

    #[inline]
    pub(super) fn headers_mut(&mut self) -> &mut [ElfShdr<L>] {
        &mut self.shdrs
    }

    /// Iterates over all sections in table order, including skipped sections.
    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = ElfSection<'_, L>> {
        ElfSection::iter(&self.shdrs, &self.shstrtab)
    }

    /// Returns the section with this ID, or `None` if the ID is out of bounds.
    #[inline]
    pub fn get(&self, id: ElfSectionId) -> Option<ElfSection<'_, L>> {
        self.iter().nth(id.index())
    }

    /// Finds the first section with this exact name. Omit the trailing NUL.
    #[inline]
    pub fn find(&self, name: impl AsRef<[u8]>) -> Option<ElfSection<'_, L>> {
        let name = name.as_ref();
        self.iter().find(|section| section.name() == name)
    }

    pub(super) fn push_section(&mut self, name: &str, mut shdr: ElfShdr<L>) -> ElfSectionId {
        let name_offset = self.shstrtab.len();
        self.shstrtab.extend_from_slice(name.as_bytes());
        self.shstrtab.push(0);
        shdr.set_sh_name(name_offset as u32);

        let id = ElfSectionId::new(self.shdrs.len());
        self.shdrs.push(shdr);
        id
    }

    pub(super) fn set_lifetimes(&mut self, lifetimes: Box<[Option<SectionLifetime>]>) {
        debug_assert_eq!(lifetimes.len(), self.shdrs.len());
        self.lifetimes = lifetimes;
    }

    pub(super) fn has_skipped_sections(&self) -> bool {
        self.lifetimes.contains(&None)
    }

    /// Returns how long the section stays mapped, or `None` before layout,
    /// for skipped sections, or for an invalid ID.
    #[inline]
    pub fn lifetime(&self, id: ElfSectionId) -> Option<SectionLifetime> {
        self.lifetimes.get(id.index()).copied().flatten()
    }

    /// Returns a section header with its runtime address in [`ElfShdr::sh_addr`].
    ///
    /// Returns `None` before layout, for skipped sections, or for an invalid ID.
    #[inline]
    pub fn mapped(&self, id: ElfSectionId) -> Option<&ElfShdr<L>> {
        self.lifetime(id)?;
        Some(&self.shdrs[id.index()])
    }

    /// Yields `(target, relocation)` section headers in ELF order when both sections are mapped.
    pub fn relocations(&self) -> impl Iterator<Item = (&ElfShdr<L>, &ElfShdr<L>)> {
        self.iter().filter_map(|section| {
            let rel = section.header();
            if !matches!(
                rel.section_type(),
                ElfSectionType::REL | ElfSectionType::RELA
            ) {
                return None;
            }
            self.lifetime(section.id())?;
            let target = self.mapped(ElfSectionId::new(rel.sh_info() as usize))?;
            Some((target, rel))
        })
    }
}
