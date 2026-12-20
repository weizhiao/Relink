use crate::{
    Error, RelocReason, Result,
    elf::{
        ElfLayout, ElfRelEntry, ElfRelType, ElfSectionId, ElfSectionIndex, ElfSectionType,
        ElfSymbol, ElfSymbolType, ElfWord, Lifecycle,
    },
    image::{
        CoreRuntimeModule, ElfCore, GlobalScope, LoadedCore, Module, ModuleScope, RawObject,
        SymbolLookup, SymbolMap, SymbolName, SyntheticSymbol,
    },
    lazy::LazyBinder,
    logging,
    memory::{ImageMemory, RegionAccess, VmAddr, VmOffset},
    object::{
        ObjectBackend, ObjectContext, ObjectSections, ObjectSegmentView, ObjectSymbolTable,
        section_entries,
    },
    observer::{
        LifecycleHandlers, RelocatedEvent, RelocatedImage, RelocatedObject, RelocationObserver,
        SymbolBindingEvent,
    },
    relocate_context_error,
    relocation::{BindingDeps, RelocHelper, RelocateArgs, RelocationArch, SymbolResolver},
    runtime::CodeContext,
    tls::TlsResolver,
};

impl<D: Send + Sync + 'static, Arch, R, Tls> RawObject<D, Arch, R, Tls>
where
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    pub(crate) fn relocate_impl<Obs, Binder>(
        self,
        args: RelocateArgs<'_, Arch, Binder>,
        observer: &mut Obs,
    ) -> Result<LoadedCore<D, Arch, R, Tls>>
    where
        Obs: RelocationObserver<Arch> + ?Sized,
        Binder: LazyBinder<Arch> + ?Sized,
    {
        logging::debug!("Relocating object: {}", self.core.name().escape_ascii());
        let RelocateArgs {
            scope,
            global,
            symbols,
            lookup_order,
            run_init,
            ..
        } = args;
        let scope = scope.unwrap_or_else(|| ModuleScope::new(self.core.domain_id()));
        // Stabilize global lookup order and retain providers until dependency
        // bindings have been installed on the relocated module.
        let global_snapshot = global.as_ref().map(GlobalScope::modules);
        let source = self.core.module_handle();
        let resolver = SymbolResolver::new(
            &source,
            &scope,
            global_snapshot.as_ref(),
            symbols.as_deref(),
            self.core.symbolic(),
            lookup_order,
        );
        let mut bindings = BindingDeps::default();
        let relocation_segments =
            ObjectSegmentView::new(self.core.segments(), self.init_segments.as_ref());
        // This pass consumes the raw object and exclusively binds its symbol table.
        let mut symtab = unsafe {
            ObjectSymbolTable::from_sections(self.symtab_id, &self.sections, &relocation_segments)?
        };
        Self::simplify_symbols(
            &self.core,
            &self.sections,
            &mut symtab,
            self.pltgot.got_base,
            &resolver,
            &mut bindings,
            observer,
        )?;

        let mut helper = RelocHelper::new(
            &self.core,
            &resolver,
            bindings,
            symtab.view(),
            relocation_segments,
            observer,
        );
        let mut backend = Arch::ObjectBackend::default();
        let ctx = ObjectContext::<Arch> {
            memory: &relocation_segments,
            symbols: symtab.view(),
            name: self.core.name(),
            slots: &self.pltgot,
        };
        backend.prepare(&ctx, &self.sections)?;
        for (target, relocation_shdr) in self.sections.relocation_sections() {
            let rels = section_entries::<Arch::Layout, ElfRelType<Arch>, _>(
                &relocation_segments,
                relocation_shdr,
            )?;
            for rel in rels {
                let place = VmAddr::new(target.sh_addr()) + rel.r_offset();
                if !helper.handle_pre(rel, place)?.is_unhandled() {
                    continue;
                }
                match backend.relocate(&ctx, rel, place) {
                    Ok(()) => continue,
                    Err(err) => {
                        if helper.handle_post(rel, place)?.is_unhandled() {
                            return Err(err);
                        }
                    }
                }
            }
        }

        let bindings = helper.into_bindings();
        drop(resolver);

        let mut lifecycle = object_lifecycle(&self.sections, &relocation_segments)?;
        let mut exports = None;
        observer.on_relocated(RelocatedEvent::new(
            &self.core,
            &mut lifecycle,
            RelocatedImage::Object(RelocatedObject {
                sections: &self.sections,
                symtab: symtab.view(),
                memory: relocation_segments,
                exports: &mut exports,
            }),
        ))?;
        let exports = exports.unwrap_or_else(|| self.default_exports(&symtab));
        self.core.inner.exports.install_object(exports);
        self.section_segments.mprotect(&relocation_segments)?;

        let RawObject {
            core,
            section_segments,
            init_segments,
            ..
        } = self;
        let core_ref = core.downgrade();
        lifecycle.initializer_mut().append_hook(move |event| {
            let core = core_ref
                .upgrade()
                .expect("object core must remain alive during initialization");
            let memory = ObjectSegmentView::new(core.segments(), init_segments.as_ref());
            let ctx = CodeContext::<Arch>::new(core.name(), &memory);
            for addr in event.lifecycle().func_addrs() {
                core.executor().call_init(ctx, addr)?;
            }
            section_segments.mprotect_final(&memory)?;
            event.lifecycle_mut().clear();
            Ok(())
        });
        core.set_lifecycle(lifecycle);

        if run_init {
            logging::trace!("[{}] Executing init functions", core.name().escape_ascii());
            core.initialize()?;
        }

        logging::info!("Relocation completed for {}", core.name().escape_ascii());

        bindings.install(core.state());
        Ok(LoadedCore::from_relocated(core, scope))
    }

    fn simplify_symbols<Obs>(
        core: &ElfCore<D, Arch, R, Tls>,
        sections: &ObjectSections<Arch::Layout>,
        symtab: &mut ObjectSymbolTable<'_, Arch::Layout>,
        got_base: VmAddr,
        resolver: &SymbolResolver<'_, Arch>,
        bindings: &mut BindingDeps,
        observer: &mut Obs,
    ) -> Result<()>
    where
        Obs: RelocationObserver<Arch> + ?Sized,
    {
        let base = core.segments().base();
        let symbol_count = symtab.symbols().len();

        // The mandatory null symbol stays zero and never participates in lookup.
        for idx in 1..symbol_count {
            let value = {
                let symbol = &symtab.symbols()[idx];
                if symbol.symbol_type() == ElfSymbolType::FILE || symbol.st_shndx().is_abs() {
                    continue;
                }

                let addr = if symbol.is_undef() {
                    let entry = symtab.view().entry(idx);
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
                    let Some(resolved) = event.finish(bindings) else {
                        return Err(unresolved_symbol_error(core, entry.name()));
                    };
                    resolved
                } else {
                    let Some(section_id) = ElfSectionId::from_symbol_shndx(symbol.st_shndx())
                    else {
                        continue;
                    };
                    VmAddr::new(sections.section(section_id).sh_addr())
                        .wrapping_add(VmOffset::new(symbol.st_value()))
                };
                if <Arch::Layout as ElfLayout>::Word::from_usize(addr.get()).to_usize()
                    != addr.get()
                {
                    return Err(relocate_context_error(
                        core.name(),
                        "object symbol",
                        Some(symtab.view().entry(idx).name()),
                        RelocReason::IntConversionOutOfRange,
                    ));
                }
                addr.wrapping_offset_from(base).get()
            };

            let symbols = symtab.symbols_mut();
            symbols[idx].set_value(value);
        }

        Ok(())
    }

    fn default_exports(
        &self,
        symtab: &ObjectSymbolTable<'_, Arch::Layout>,
    ) -> SymbolMap<Arch::Layout> {
        // Objects have no GNU version table and satisfy requests by name.
        let mut exports = SymbolMap::empty();
        exports.ignore_versions();
        let view = symtab.view();
        for (idx, symbol) in symtab.symbols().iter().enumerate() {
            if !symbol.is_exported() || self.symbol_uses_init_memory(symbol) {
                continue;
            }
            insert_export(&mut exports, view.entry(idx).name(), symbol);
        }
        exports
    }

    fn symbol_uses_init_memory(&self, symbol: &ElfSymbol<Arch::Layout>) -> bool {
        let Some(init_segments) = self.init_segments.as_ref() else {
            return false;
        };
        if matches!(
            symbol.st_shndx(),
            ElfSectionIndex::ABS | ElfSectionIndex::COMMON
        ) {
            return false;
        }
        let Some(section_id) = ElfSectionId::from_symbol_shndx(symbol.st_shndx()) else {
            return false;
        };
        let section_addr = VmAddr::new(self.sections.section(section_id).sh_addr());
        init_segments.contains_addr(section_addr)
    }
}

// Entries contain target addresses only after the array itself has been relocated.
fn object_lifecycle<L: ElfLayout>(
    sections: &ObjectSections<L>,
    memory: &impl ImageMemory,
) -> Result<LifecycleHandlers> {
    // A relocatable file can contain separate .init_array.N and .fini_array.N
    // sections in any header order. Equal priorities retain their ELF order.
    let mut arrays = alloc::vec::Vec::new();
    for (idx, shdr) in sections.headers().iter().enumerate() {
        let prefix = match shdr.section_type() {
            ElfSectionType::INIT_ARRAY => ".init_array.",
            ElfSectionType::FINI_ARRAY => ".fini_array.",
            _ => continue,
        };
        let id = ElfSectionId::new(idx);
        if sections.mapped_section(id).is_some() {
            let priority = sections
                .section_name(id)
                .to_str()
                .ok()
                .and_then(|name| name.strip_prefix(prefix))
                .and_then(|suffix| suffix.parse::<u16>().ok())
                .unwrap_or(u16::MAX);
            arrays.push((priority, shdr));
        }
    }
    arrays.sort_by_key(|(priority, _)| *priority);
    let mut init = Lifecycle::default();
    let mut fini = Lifecycle::default();
    for (_, shdr) in arrays {
        let lifecycle = if shdr.section_type() == ElfSectionType::INIT_ARRAY {
            &mut init
        } else {
            &mut fini
        };
        lifecycle.extend_array(section_entries::<L, L::Word, _>(memory, shdr)?);
    }
    Ok(LifecycleHandlers::from_elf(init, fini))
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

#[cold]
fn unresolved_symbol_error<D, Arch, R, Tls>(core: &ElfCore<D, Arch, R, Tls>, name: &[u8]) -> Error
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    relocate_context_error(
        core.name(),
        "object symbol",
        Some(name),
        RelocReason::UnknownSymbol,
    )
}
