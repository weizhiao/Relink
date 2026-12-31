//! Dynamic ELF relocation.
use super::{
    BindingDeps, DynamicRelocation, RelocateArgs, RelocationArch, SymbolResolver,
    symbol::SymbolBinding,
};
use crate::{
    ByteRepr, Error, RelocReason, Result,
    elf::{ElfLayout, ElfRelEntry, ElfRelType, ElfWord, SymbolTableView},
    hint::likely,
    image::{CoreRuntimeModule, ElfCore, GlobalScope, LoadedCore, ModuleScope, RawDynamic},
    lazy::{LazyBinder, rebase_jump_slot},
    logging,
    memory::{ImageMemory, ImageMemoryExt, RegionAccess, VmAddr},
    observer::{
        RelocatedEvent, RelocatedImage, RelocationEvent, RelocationObserver, SymbolBindingEvent,
    },
    relocate_context_error,
    tls::{TlsDescBinding, TlsResolver},
};
use alloc::{collections::BTreeMap, vec};

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RawDynamic<D, Arch, R, Tls>
{
    pub(crate) unsafe fn relocate_impl<Obs, Binder>(
        self,
        mut args: RelocateArgs<'_, Arch, Binder>,
        observer: &mut Obs,
    ) -> Result<LoadedCore<D, Arch, R, Tls>>
    where
        Obs: RelocationObserver<Arch> + ?Sized,
        Binder: LazyBinder<Arch> + ?Sized,
        <Arch::Layout as ElfLayout>::Word: ByteRepr,
    {
        logging::info!("Relocating dynamic library: {}", self.name().escape_ascii());

        let scope = args
            .scope
            .take()
            .unwrap_or_else(|| ModuleScope::new(self.domain_id()));
        let lazy = self.prepare_lazy_binding(&args, &scope)?;
        let tables = self.relocation();
        // SAFETY: the caller guarantees valid, exclusive relocation targets for this image.
        unsafe { tables.apply_relative(self.segments())? };

        // Keep the global providers alive through installation of binding effects.
        let needs_resolver = tables.has_other_relocations();
        let global_snapshot = args
            .global
            .as_ref()
            .filter(|_| needs_resolver)
            .map(GlobalScope::modules);
        let bindings = if needs_resolver {
            let source = self.module_handle();
            let resolver = SymbolResolver::new(
                &source,
                &scope,
                global_snapshot.as_ref(),
                args.linker.map(|symbols| symbols.as_ref()),
                self.symbolic(),
                args.lookup_order,
            );
            DynamicRelocator::new(&self, &resolver, observer).apply(tables, lazy)?
        } else {
            BindingDeps::default()
        };

        if !scope.is_empty() {
            logging::debug!(
                "[{}] Lookup scope: {:?}",
                self.name().escape_ascii(),
                &scope
            );
        }
        let mut lifecycle = self.resolve_lifecycle()?;
        observer.on_relocated(RelocatedEvent::new(
            &self,
            &mut lifecycle,
            RelocatedImage::Dynamic(&self),
        ))?;
        self.set_lifecycle(lifecycle);
        self.publish_tls()?;

        // Immediate and deferred constructors must see the same page permissions.
        if !lazy && let Some(relro) = self.relro() {
            relro.apply(self.segments())?;
        }

        let loaded = LoadedCore::new(self.into_core(), scope, bindings);
        if args.linker.is_none() {
            loaded.initialize()?;
        }
        Ok(loaded)
    }
}

/// Only unhandled relocations may fall back to a custom handler or observer.
/// Errors from a handler propagate immediately.
#[must_use]
pub(crate) enum RelocOutcome {
    Applied,
    Unhandled(RelocReason),
}

/// Per-image state for dynamic and PLT relocations.
pub(crate) struct DynamicRelocator<
    'find,
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
    Obs: ?Sized,
> {
    pub(crate) core: &'find ElfCore<D, Arch, R, Tls>,
    pub(crate) resolver: &'find SymbolResolver<'find, Arch>,
    symbol_cache: Option<SymbolBinding<'find, Arch>>,
    pub(crate) split_tlsdesc: BTreeMap<(usize, isize), TlsDescBinding>,
    pub(crate) bindings: BindingDeps,
    pub(crate) symbols: SymbolTableView<'find, Arch::Layout>,
    observer: &'find mut Obs,
}

impl<'find, D, Arch, R, Tls, Obs> DynamicRelocator<'find, D, Arch, R, Tls, Obs>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
    Obs: RelocationObserver<Arch> + ?Sized,
    <Arch::Layout as ElfLayout>::Word: ByteRepr,
{
    fn new(
        core: &'find ElfCore<D, Arch, R, Tls>,
        resolver: &'find SymbolResolver<'find, Arch>,
        observer: &'find mut Obs,
    ) -> Self {
        Self {
            core,
            resolver,
            symbol_cache: None,
            split_tlsdesc: Default::default(),
            bindings: BindingDeps::default(),
            symbols: core.inner.exports.elf_symbols().view(),
            observer,
        }
    }

    // Keep both loops out of the caller that sets up the image and its lifecycle.
    #[inline(never)]
    fn apply(mut self, tables: &DynamicRelocation<Arch>, lazy: bool) -> Result<BindingDeps> {
        self.apply_dynamic(tables)?;
        self.apply_plt(&tables.plt, lazy)?;
        Ok(self.bindings)
    }

    fn apply_dynamic(&mut self, tables: &DynamicRelocation<Arch>) -> Result<()> {
        let memory = self.core.segments();
        let base = memory.base();
        for rel in tables.dynamic() {
            let place = base + rel.r_offset();
            if !self.should_apply(rel, place)? {
                continue;
            }
            let kind = rel.r_type();
            if kind == Arch::RELATIVE {
                // Uncounted relative entries, including Android packed relocations.
                unsafe { Arch::apply_relative(rel, memory)? };
                continue;
            }
            let outcome = if kind == Arch::GOT || kind == Arch::SYMBOLIC {
                if let Some(addr) = self.bind_symbol_addr(rel)? {
                    let addend = unsafe { rel.read_addend(memory, place)? };
                    self.write_word(place, addr.wrapping_add_signed(addend).get())?;
                    continue;
                }
                RelocOutcome::Unhandled(RelocReason::UnknownSymbol)
            } else if Arch::COPY == Some(kind) {
                self.apply_copy(rel, place)?
            } else {
                self.apply_special(rel, place, Arch::is_tls(kind))?
            };
            if let RelocOutcome::Unhandled(reason) = outcome {
                self.handle_fallback(rel, place, reason)?;
            }
        }
        Ok(())
    }

    fn apply_plt(&mut self, plt: &[ElfRelType<Arch>], lazy: bool) -> Result<()> {
        let memory = self.core.segments();
        let base = memory.base();
        for rel in plt {
            let place = base + rel.r_offset();
            if !self.should_apply(rel, place)? {
                continue;
            }
            let kind = rel.r_type();
            let outcome = if likely(Arch::JUMP_SLOT == Some(kind)) {
                if lazy {
                    rebase_jump_slot::<Arch, _>(memory, place)?;
                    continue;
                }
                if let Some(addr) = self.bind_symbol_addr(rel)? {
                    self.write_word(place, addr.get())?;
                    continue;
                }
                RelocOutcome::Unhandled(RelocReason::UnknownSymbol)
            } else {
                // Only descriptor relocations belong in the PLT's TLS path.
                self.apply_special(rel, place, Arch::tlsdesc_relocation(kind).is_some())?
            };
            if let RelocOutcome::Unhandled(reason) = outcome {
                self.handle_fallback(rel, place, reason)?;
            }
        }
        Ok(())
    }

    fn apply_special(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
        is_tls: bool,
    ) -> Result<RelocOutcome> {
        if Arch::IRELATIVE == Some(rel.r_type()) {
            let memory = self.core.segments();
            let addend = unsafe { rel.read_addend(memory, place)? };
            let resolver = memory.base().wrapping_add_signed(addend);
            let resolved = unsafe { self.core.resolve_ifunc(resolver)? };
            self.write_word(place, resolved.get())?;
            Ok(RelocOutcome::Applied)
        } else if is_tls {
            self.apply_tls(rel, place)
        } else {
            Ok(RelocOutcome::Unhandled(RelocReason::Unsupported))
        }
    }

    #[cold]
    fn apply_copy(&mut self, rel: &ElfRelType<Arch>, place: VmAddr) -> Result<RelocOutcome> {
        let target = self.symbols.entry(rel.r_symbol());
        if let Some((definition, effect)) = self.resolver.find_copy(&target)
            && let Some((symbol, source)) = definition.definition(&**self.core)
        {
            let addr = unsafe { source.resolve_symbol(symbol)? };
            let mut bytes = vec![0; target.symbol().st_size()];
            unsafe {
                source.memory().read_bytes(addr, &mut bytes)?;
                self.core.segments().write_bytes(place, &bytes)?;
            }
            self.bindings.record(&self.core.state, effect);
            Ok(RelocOutcome::Applied)
        } else {
            Ok(RelocOutcome::Unhandled(RelocReason::UnknownSymbol))
        }
    }

    #[inline]
    pub(crate) fn write_word(&self, place: VmAddr, value: usize) -> Result<()> {
        let word = <Arch::Layout as ElfLayout>::Word::from_usize(value);
        unsafe { self.core.segments().write_value(place, word) }
    }

    #[inline]
    fn event<'a>(
        &'a mut self,
        rel: &'a ElfRelType<Arch>,
        place: VmAddr,
    ) -> (RelocationEvent<'a, D, Arch, R, Tls>, &'a mut Obs) {
        let event = RelocationEvent::dynamic(
            self.core,
            rel,
            place,
            self.core.segments(),
            self.resolver,
            &mut self.bindings,
            self.symbols,
        );
        (event, self.observer)
    }

    #[inline]
    fn should_apply(&mut self, rel: &ElfRelType<Arch>, place: VmAddr) -> Result<bool> {
        let (mut event, observer) = self.event(rel, place);
        Ok(observer.on_relocation_pre(&mut event)?.is_unhandled() && rel.r_type() != Arch::NONE)
    }

    fn handle_fallback(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
        reason: RelocReason,
    ) -> Result<()> {
        let (mut event, observer) = self.event(rel, place);
        if matches!(reason, RelocReason::Unsupported)
            && !Arch::relocate_custom(&mut event)?.is_unhandled()
        {
            return Ok(());
        }
        if observer.on_relocation_post(&mut event)?.is_unhandled() {
            return Err(self.reloc_error(rel, reason));
        }
        Ok(())
    }

    #[cold]
    fn reloc_error(&self, rel: &ElfRelType<Arch>, reason: RelocReason) -> Error {
        let name = (rel.r_symbol() != 0).then(|| self.symbols.entry(rel.r_symbol()).name());
        relocate_context_error(
            self.core.name(),
            Arch::rel_type_to_str(rel.r_type()),
            name,
            reason,
        )
    }

    #[inline]
    fn bind_symbol_addr(&mut self, rel: &ElfRelType<Arch>) -> Result<Option<VmAddr>> {
        // Cache only ordinary bindings within this module's fixed lookup scope.
        // The definition depends on the symbol, not the relocation type.
        // COPY and TLS lookups use their separate paths. Keep the definition,
        // not its address: IFUNC and custom address resolvers still run per site.
        let index = rel.r_symbol();
        let cached = match &self.symbol_cache {
            Some(cached) if cached.index == index => cached,
            _ => self
                .symbol_cache
                .insert(self.resolver.lookup(self.core, self.symbols, index)),
        };
        let (resolved, effect) = cached.resolve(&**self.core)?;
        let mut event = SymbolBindingEvent::new(
            self.core,
            Some(rel),
            cached.symbol,
            cached.name,
            resolved,
            effect,
        );
        self.observer.on_symbol_binding(&mut event)?;
        Ok(event.finish(&mut self.bindings))
    }
}
