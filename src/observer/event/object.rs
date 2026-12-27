use crate::{
    elf::{ElfLayout, NativeElfLayout, SymbolEntry, SymbolTableView},
    image::SymbolMap,
    memory::{HostRegion, RegionAccess},
    object::{ObjectSections, ObjectSegmentView},
};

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
    /// range to the size reported by [`ObjectSections::mapped`].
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
