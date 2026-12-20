use super::{ObjectSections, SectionLifetime, section::section_ptr, section_entries};
use crate::{
    ParseShdrError, RelocReason, Result,
    elf::{
        ElfLayout, ElfRelEntry, ElfRelType, ElfSectionId, ElfSectionType, ElfStringTable,
        ElfSymbol, ElfSymbolType, ElfWord, SymbolTableView,
    },
    image::{RawObject, SymbolLookup, SymbolMap, SymbolName, SyntheticSymbol},
    memory::{ImageMemory, RegionAccess, VmAddr, VmOffset},
    observer::{RelocationObserver, SymbolBindingEvent},
    relocate_context_error,
    relocation::{BindingDeps, RelocationArch, SymbolResolver},
    tls::TlsResolver,
};
use core::ptr::NonNull;

/// Relocation workspace for relocatable-object symbols.
pub(crate) struct ObjectSymbolTable<'a, L: ElfLayout> {
    symbols: &'a mut [ElfSymbol<L>],
    strtab: ElfStringTable<'a>,
}

impl<'a, L: ElfLayout> ObjectSymbolTable<'a, L> {
    /// Borrows distinct symbol and string sections from an object being relocated.
    ///
    /// # Safety
    /// The caller must own the relocation pass and have exclusive access to the
    /// symbol entries while binding them.
    pub(crate) unsafe fn from_sections(
        id: ElfSectionId,
        sections: &ObjectSections<L>,
        memory: &'a impl ImageMemory,
    ) -> Result<Self> {
        let (mut symbols, strtab) = Self::locate(id, sections, memory)?;
        Ok(Self {
            symbols: unsafe { symbols.as_mut() },
            strtab,
        })
    }

    pub(crate) fn locate(
        id: ElfSectionId,
        sections: &ObjectSections<L>,
        memory: &'a impl ImageMemory,
    ) -> Result<(NonNull<[ElfSymbol<L>]>, ElfStringTable<'a>)> {
        let header = sections
            .mapped_section(id)
            .ok_or_else(|| ParseShdrError::malformed("object symbol table is not mapped"))?;
        let strings = sections
            .mapped_section(ElfSectionId::new(header.sh_link() as usize))
            .filter(|section| section.section_type() == ElfSectionType::STRTAB)
            .ok_or_else(|| {
                ParseShdrError::malformed("object symbol table requires a mapped string table")
            })?;
        let strtab = ElfStringTable::new(section_entries(memory, strings)?);
        Ok((section_ptr(memory, header)?, strtab))
    }

    #[inline]
    pub(crate) fn view(&self) -> SymbolTableView<'_, L> {
        SymbolTableView {
            symbols: self.symbols,
            strtab: &self.strtab,
            #[cfg(feature = "version")]
            version: None,
        }
    }

    // Only a custom layout that skips sections needs a reference scan. An
    // undefined symbol used solely by discarded code need not be resolved.
    fn referenced_symbols<Arch: RelocationArch<Layout = L>>(
        &self,
        sections: &ObjectSections<L>,
        memory: &impl ImageMemory,
    ) -> Result<Option<alloc::vec::Vec<bool>>> {
        if !sections.has_skipped_sections() {
            return Ok(None);
        }
        let mut used = alloc::vec![false; self.symbols.len()];
        for (_, table) in sections.relocation_sections() {
            for rel in section_entries::<L, ElfRelType<Arch>, _>(memory, table)? {
                if rel.r_type() != Arch::NONE && rel.r_symbol() != 0 {
                    *used.get_mut(rel.r_symbol()).ok_or_else(|| {
                        ParseShdrError::malformed("relocation symbol index is out of range")
                    })? = true;
                }
            }
        }
        Ok(Some(used))
    }

    pub(super) fn resolve<D, Arch, R, Tls, Obs>(
        &mut self,
        object: &RawObject<D, Arch, R, Tls>,
        resolver: &SymbolResolver<'_, Arch>,
        observer: &mut Obs,
    ) -> Result<BindingDeps>
    where
        D: Send + Sync + 'static,
        Arch: RelocationArch<Layout = L>,
        R: RegionAccess,
        Tls: TlsResolver<Arch>,
        Obs: RelocationObserver<Arch> + ?Sized,
    {
        let core = &object.core;
        let base = core.segments().base();
        let got_base = object.slots.got_base;
        let mut bindings = BindingDeps::default();
        let referenced = self
            .referenced_symbols::<Arch>(&object.sections, &object.init.memory(core.segments()))?;

        // The mandatory null symbol stays zero and never participates in lookup.
        for idx in 1..self.symbols.len() {
            let value = {
                let symbol = &self.symbols[idx];
                if symbol.symbol_type() == ElfSymbolType::FILE || symbol.st_shndx().is_abs() {
                    continue;
                }

                let addr = if symbol.is_undef() {
                    if referenced.as_ref().is_some_and(|used| !used[idx]) {
                        continue;
                    }
                    let entry = self.view().entry(idx);
                    let definition = resolver.find(&entry);
                    let effect = definition
                        .as_ref()
                        .map(|definition| definition.effect(&**core))
                        .unwrap_or_default();
                    let resolved = definition
                        .as_ref()
                        .map(|definition| definition.resolve(&**core))
                        .transpose()?
                        .or_else(|| {
                            (entry.name() == b"_GLOBAL_OFFSET_TABLE_" && got_base != VmAddr::null())
                                .then_some(got_base)
                        });
                    let mut event =
                        SymbolBindingEvent::new(core, None, symbol, entry.name(), resolved, effect);
                    observer.on_symbol_binding(&mut event)?;
                    let Some(resolved) = event.finish(&mut bindings) else {
                        return Err(relocate_context_error(
                            core.name(),
                            "object symbol",
                            Some(entry.name()),
                            RelocReason::UnknownSymbol,
                        ));
                    };
                    resolved
                } else {
                    let Some(section_id) = ElfSectionId::from_symbol_shndx(symbol.st_shndx())
                    else {
                        continue;
                    };
                    let Some(section) = object.sections.mapped_section(section_id) else {
                        if referenced.as_ref().is_some_and(|used| !used[idx]) {
                            continue;
                        }
                        return Err(relocate_context_error(
                            core.name(),
                            "object symbol",
                            Some(self.view().entry(idx).name()),
                            RelocReason::UnmappedSection,
                        ));
                    };
                    VmAddr::new(section.sh_addr()).wrapping_add(VmOffset::new(symbol.st_value()))
                };
                if L::Word::from_usize(addr.get()).to_usize() != addr.get() {
                    return Err(relocate_context_error(
                        core.name(),
                        "object symbol",
                        Some(self.view().entry(idx).name()),
                        RelocReason::IntConversionOutOfRange,
                    ));
                }
                addr.wrapping_offset_from(base).get()
            };

            self.symbols[idx].set_value(value);
        }
        Ok(bindings)
    }

    pub(super) fn default_exports(&self, sections: &ObjectSections<L>) -> SymbolMap<L> {
        // Objects have no GNU version table and satisfy requests by name.
        let mut exports = SymbolMap::empty();
        exports.ignore_versions();
        let view = self.view();
        for (idx, symbol) in self.symbols.iter().enumerate() {
            if !symbol.is_exported() {
                continue;
            }
            if let Some(id) = ElfSectionId::from_symbol_shndx(symbol.st_shndx())
                && sections.lifetime(id) != Some(SectionLifetime::Core)
            {
                continue;
            }
            insert_export(&mut exports, view.entry(idx).name(), symbol);
        }
        exports
    }
}

/// Keeps the first definition, except that a strong export replaces a weak one.
fn insert_export<L: ElfLayout>(exports: &mut SymbolMap<L>, name: &[u8], symbol: &ElfSymbol<L>) {
    if exports
        .lookup(&mut SymbolLookup::new(name))
        .is_some_and(|previous| !previous.is_weak() || symbol.is_weak())
    {
        return;
    }
    let name = SymbolName::try_from(name).expect("symbol name contains NUL");
    exports.insert(SyntheticSymbol::from_elf(name, symbol, None));
}

impl<L: ElfLayout> SymbolTableView<'_, L> {
    pub(crate) fn object_symbol_addr(&self, base: VmAddr, index: usize) -> VmAddr {
        if index == 0 {
            return VmAddr::null();
        }
        let symbol = self
            .get_raw(index)
            .expect("relocation symbol index is out of bounds");
        if symbol.st_shndx().is_abs() {
            return VmAddr::new(symbol.st_value());
        }
        VmAddr::new(L::Word::from_usize(base.get().wrapping_add(symbol.st_value())).to_usize())
    }
}
