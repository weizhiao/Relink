use crate::{
    elf::{ElfLayout, ElfSectionId, NativeElfLayout, SymbolEntry, SymbolTableView},
    image::{ElfCore, SymbolMap},
    memory::{HostRegion, ImageMemory, RegionAccess, VmAddr},
    object::{
        ObjectSections, ObjectSegmentView,
        layout::{SectionGroup, SectionPlacement},
    },
    relocation::RelocationArch,
    tls::TlsResolver,
};
use alloc::vec::Vec;
use core::ptr::NonNull;

use super::lifecycle::LifecycleHandlers;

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

    /// Excludes `id` from object section layout.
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

/// An object after relocation, before memory protection and initialization.
///
/// Exposes section headers, memory, and symbols. Observers can supply a
/// [`SymbolMap`]; otherwise the loader builds the default exports.
pub struct ObjectRelocatedEvent<
    'event,
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: &'event ElfCore<D, Arch, R, Tls>,
    sections: &'event ObjectSections<Arch::Layout>,
    symtab: SymbolTableView<'event, Arch::Layout>,
    memory: ObjectSegmentView<'event, R>,
    exports: Option<SymbolMap<Arch::Layout>>,
    lifecycle: LifecycleHandlers,
}

impl<
    'event,
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
> ObjectRelocatedEvent<'event, D, Arch, R, Tls>
{
    #[inline]
    pub(crate) fn new(
        core: &'event ElfCore<D, Arch, R, Tls>,
        sections: &'event ObjectSections<Arch::Layout>,
        symtab: SymbolTableView<'event, Arch::Layout>,
        memory: ObjectSegmentView<'event, R>,
        lifecycle: LifecycleHandlers,
    ) -> Self {
        Self {
            core,
            sections,
            symtab,
            memory,
            exports: None,
            lifecycle,
        }
    }

    /// Returns the relocated object core.
    #[inline]
    pub const fn core(&self) -> &ElfCore<D, Arch, R, Tls> {
        self.core
    }

    /// Returns relocated object section metadata.
    #[inline]
    pub const fn sections(&self) -> &'event ObjectSections<Arch::Layout> {
        self.sections
    }

    /// Returns whether one section participates in the runtime object layout.
    #[inline]
    pub fn section_is_mapped(&self, id: ElfSectionId) -> bool {
        self.sections.section_is_mapped(id)
    }

    /// Returns the relocated symbol at its ELF symbol table index.
    ///
    /// # Panics
    /// Panics if `index` is out of bounds.
    #[inline]
    pub fn symbol(&self, index: usize) -> SymbolEntry<'event, Arch::Layout> {
        self.symtab.entry(index)
    }

    /// Iterates over relocated object symbols.
    #[inline]
    pub fn symbols(&self) -> impl Iterator<Item = SymbolEntry<'event, Arch::Layout>> {
        let view = self.symtab;
        (0..view.symbols.len()).map(move |index| view.entry(index))
    }

    /// Returns relocated object memory.
    #[inline]
    pub const fn memory(&self) -> ObjectSegmentView<'event, R> {
        self.memory
    }

    /// Returns the relocated VM address of one mapped section.
    #[inline]
    pub fn section_addr(&self, id: ElfSectionId) -> Option<VmAddr> {
        self.section_is_mapped(id)
            .then(|| VmAddr::new(self.sections.section(id).sh_addr()))
    }

    /// Returns the size of one section.
    #[inline]
    pub fn section_size(&self, id: ElfSectionId) -> usize {
        self.sections.section(id).sh_size()
    }

    /// Translates the beginning of one relocated section into a host pointer.
    #[inline]
    pub fn section_host_ptr(&self, id: ElfSectionId) -> Option<NonNull<u8>> {
        self.section_host_ptr_range(id, self.section_size(id))
    }

    /// Translates the beginning of one relocated section range into a host
    /// pointer.
    pub fn section_host_ptr_range(&self, id: ElfSectionId, len: usize) -> Option<NonNull<u8>> {
        let addr = self.section_addr(id)?;
        if len > self.section_size(id) {
            return None;
        }
        self.memory.host_ptr_range(addr, len)
    }

    /// Replaces runtime exports with the supplied symbol table.
    #[inline]
    pub fn set_exports(&mut self, exports: SymbolMap<Arch::Layout>) {
        self.exports = Some(exports);
    }

    /// Returns mutable lifecycle setup for initialization and finalization.
    #[inline]
    pub fn lifecycle_mut(&mut self) -> &mut LifecycleHandlers {
        &mut self.lifecycle
    }

    #[inline]
    pub(crate) fn into_parts(self) -> (Option<SymbolMap<Arch::Layout>>, LifecycleHandlers) {
        (self.exports, self.lifecycle)
    }
}
