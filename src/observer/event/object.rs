use crate::{
    elf::{ElfLayout, ElfSectionId, NativeElfLayout, SymbolEntry, SymbolTableView},
    image::SymbolMap,
    memory::{HostRegion, RegionAccess},
    object::{
        ObjectSections, ObjectSegmentView,
        layout::{SectionGroup, SectionPlacement},
    },
};
use alloc::vec::Vec;

/// Relocatable-object layout event emitted before section addresses are assigned.
pub struct SectionLayoutEvent<'event, L: ElfLayout = NativeElfLayout> {
    sections: &'event ObjectSections<L>,
    placements: Vec<Option<SectionPlacement>>,
}

impl<'event, L: ElfLayout> SectionLayoutEvent<'event, L> {
    #[inline]
    pub(crate) fn new(sections: &'event ObjectSections<L>) -> Self {
        let mut placements = Vec::new();
        placements.resize(sections.headers().len(), None);
        Self {
            sections,
            placements,
        }
    }

    #[inline]
    pub(crate) fn into_placements(self) -> Vec<Option<SectionPlacement>> {
        self.placements
    }

    /// Returns all section ids in table order.
    #[inline]
    pub fn section_ids(&self) -> impl Iterator<Item = ElfSectionId> + '_ {
        (0..self.sections.headers().len()).map(ElfSectionId::new)
    }

    /// Places `id` in `group`.
    #[inline]
    pub fn place(&mut self, id: ElfSectionId, group: SectionGroup) {
        self.placements[id.index()] = Some(SectionPlacement::Place(group));
    }

    /// Excludes `id` and its symbols from the object layout and default exports.
    /// Relocation fails if a retained relocation references a skipped definition.
    #[inline]
    pub fn skip(&mut self, id: ElfSectionId) {
        self.placements[id.index()] = Some(SectionPlacement::Skip);
    }

    /// Returns the explicit group override for `id`, if one was set.
    #[inline]
    pub fn group(&self, id: ElfSectionId) -> Option<SectionGroup> {
        match self.placements[id.index()] {
            Some(SectionPlacement::Place(group)) => Some(group),
            Some(SectionPlacement::Skip) | None => None,
        }
    }

    /// Returns the validated object sections.
    #[inline]
    pub fn sections(&self) -> &ObjectSections<L> {
        self.sections
    }
}

/// Relocated object data before memory protection and initialization.
///
/// Use [`Self::set_exports`] to override the default exports built from the symbol table.
pub struct RelocatedObject<'event, L: ElfLayout = NativeElfLayout, R: RegionAccess = HostRegion> {
    pub(crate) sections: &'event ObjectSections<L>,
    pub(crate) symtab: SymbolTableView<'event, L>,
    pub(crate) memory: ObjectSegmentView<'event, R>,
    pub(crate) exports: &'event mut Option<SymbolMap<L>>,
}

impl<'event, L: ElfLayout, R: RegionAccess> RelocatedObject<'event, L, R> {
    /// Returns relocated object section metadata.
    #[inline]
    pub const fn sections(&self) -> &'event ObjectSections<L> {
        self.sections
    }

    /// Iterates over relocated symbols in ELF symbol table order.
    /// Use `symbols().nth(index)` to look up one entry by index.
    #[inline]
    pub fn symbols(&self) -> impl Iterator<Item = SymbolEntry<'event, L>> {
        let view = self.symtab;
        (0..view.symbols.len()).map(move |index| view.entry(index))
    }

    /// Returns the core and init-only mappings. For section access, limit the
    /// range to the size reported by [`ObjectSections::mapped_section`].
    #[inline]
    pub const fn memory(&self) -> ObjectSegmentView<'event, R> {
        self.memory
    }

    /// Replaces runtime exports with the supplied symbol table.
    #[inline]
    pub fn set_exports(&mut self, exports: SymbolMap<L>) {
        *self.exports = Some(exports);
    }
}
