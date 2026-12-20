use crate::{
    Result,
    elf::{
        ElfLayout, ElfRelEntry, ElfRelType, ElfSectionId, ElfSectionType, Lifecycle,
        SymbolTableView,
    },
    image::{CoreRuntimeModule, GlobalScope, LoadedCore, Module, ModuleScope, RawObject},
    lazy::LazyBinder,
    logging,
    memory::{ImageMemory, RegionAccess, VmAddr},
    object::{ObjectBackend, ObjectContext, ObjectSections, ObjectSymbolTable, section_entries},
    observer::{
        LifecycleHandlers, RelocatedEvent, RelocatedImage, RelocatedObject, RelocationEvent,
        RelocationObserver,
    },
    relocation::{RelocateArgs, RelocationArch, SymbolResolver},
    tls::TlsResolver,
};
use alloc::boxed::Box;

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
        let memory = self.init.memory(self.core.segments());
        // This pass consumes the raw object and exclusively binds its symbol table.
        let mut symtab =
            unsafe { ObjectSymbolTable::from_sections(self.symtab_id, &self.sections, &memory)? };
        let bindings = symtab.resolve(&self, &resolver, observer)?;
        drop(resolver);
        self.apply_relocations(&memory, symtab.view(), observer)?;

        let mut lifecycle = object_lifecycle(&self.sections, &memory)?;
        let mut exports = None;
        observer.on_relocated(RelocatedEvent::new(
            &self.core,
            &mut lifecycle,
            RelocatedImage::Object(RelocatedObject {
                sections: &self.sections,
                symtab: symtab.view(),
                memory,
                exports: &mut exports,
            }),
        ))?;
        let exports = exports.unwrap_or_else(|| symtab.default_exports(&self.sections));
        self.core.inner.exports.install_object(exports);
        self.init.protections.mprotect(&memory)?;

        let Self { core, init, .. } = self;
        *core.object_init.lock() = Some(Box::new(init));
        core.set_lifecycle(lifecycle);

        if run_init {
            logging::trace!("[{}] Executing init functions", core.name().escape_ascii());
            core.initialize()?;
        }

        logging::info!("Relocation completed for {}", core.name().escape_ascii());

        bindings.install(core.state());
        Ok(LoadedCore::from_relocated(core, scope))
    }

    fn apply_relocations<Obs: RelocationObserver<Arch> + ?Sized>(
        &self,
        memory: &impl ImageMemory,
        symbols: SymbolTableView<'_, Arch::Layout>,
        observer: &mut Obs,
    ) -> Result<()> {
        let ctx = ObjectContext::<Arch> {
            memory,
            symbols,
            name: self.core.name(),
            slots: &self.slots,
        };
        let mut backend = Arch::ObjectBackend::default();
        backend.prepare(&ctx, &self.sections)?;
        for (target, table) in self.sections.relocation_sections() {
            let base = VmAddr::new(target.sh_addr());
            for rel in section_entries::<Arch::Layout, ElfRelType<Arch>, _>(memory, table)? {
                let place = base + rel.r_offset();
                let mut event = RelocationEvent::object(&self.core, rel, place, memory, symbols);
                if !observer.on_relocation_pre(&mut event)?.is_unhandled() {
                    continue;
                }
                if let Err(err) = backend.relocate(&ctx, rel, place)
                    && observer.on_relocation_post(&mut event)?.is_unhandled()
                {
                    return Err(err);
                }
            }
        }
        Ok(())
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
