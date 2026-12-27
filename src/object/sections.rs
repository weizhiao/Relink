use super::SectionLifetime;
use crate::elf::{ElfLayout, ElfSectionId, ElfSectionType, ElfShdr, NativeElfLayout, SectionTable};
use alloc::boxed::Box;
use core::ops::Deref;

/// A relocatable object's [`SectionTable`] and mapping lifetimes after layout.
///
/// Dereferences to the full table, including skipped sections. Use [`Self::mapped`]
/// to check whether a section has a runtime address.
pub struct ObjectSections<L: ElfLayout = NativeElfLayout> {
    pub(super) table: SectionTable<L>,
    pub(super) lifetimes: Box<[Option<SectionLifetime>]>,
}

impl<L: ElfLayout> Deref for ObjectSections<L> {
    type Target = SectionTable<L>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.table
    }
}

impl<L: ElfLayout> ObjectSections<L> {
    pub(super) fn has_skipped_sections(&self) -> bool {
        self.lifetimes.contains(&None)
    }

    /// Returns how long the section stays mapped, or `None` for a skipped or invalid section.
    #[inline]
    pub fn lifetime(&self, id: ElfSectionId) -> Option<SectionLifetime> {
        self.lifetimes.get(id.index()).copied().flatten()
    }

    /// Returns a section header with its runtime address in [`ElfShdr::sh_addr`].
    ///
    /// Returns `None` for skipped sections or invalid IDs.
    #[inline]
    pub fn mapped(&self, id: ElfSectionId) -> Option<&ElfShdr<L>> {
        self.lifetime(id)?;
        Some(&self.headers()[id.index()])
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
