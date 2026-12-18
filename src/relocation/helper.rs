use crate::{
    Error, RelocReason, Result,
    elf::{ElfRelEntry, ElfRelType, ElfSymbol, SymbolEntry, SymbolTableView},
    hint::unlikely,
    image::{ElfCore, Module, ModuleInstanceId, ModuleState},
    memory::{ImageMemory, RegionAccess, VmAddr},
    observer::{RelocationObserver, SymbolBindingEvent},
    relocate_context_error,
    relocation::{
        BindingEffect, HandleResult, RelocationArch, RelocationEvent, SymDef, SymbolResolver,
    },
    segment::ElfSegments,
    tls::{TLS_GET_ADDR_SYMBOL, TlsDescBinding, TlsRelocOutcome, TlsResolver},
};
use alloc::{collections::BTreeMap, vec::Vec};

/// Providers actually selected while relocating one module.
///
/// Eager relocation collects these locally and installs them in [`ModuleState`]
/// only on success. Lazy lookup updates the installed set directly.
#[derive(Default)]
pub(crate) struct BindingDeps {
    providers: Vec<ModuleInstanceId>,
    pins: Vec<ModuleInstanceId>,
}

impl BindingDeps {
    pub(crate) fn providers(&self) -> &[ModuleInstanceId] {
        &self.providers
    }

    pub(crate) fn pins(&self) -> &[ModuleInstanceId] {
        &self.pins
    }

    #[inline]
    pub(crate) fn record(&mut self, effect: BindingEffect) {
        self.extend(effect.provider, effect.pin());
    }

    pub(crate) fn extend(
        &mut self,
        providers: impl IntoIterator<Item = ModuleInstanceId>,
        pins: impl IntoIterator<Item = ModuleInstanceId>,
    ) {
        for provider in providers {
            if !self.providers.contains(&provider) {
                self.providers.push(provider);
            }
        }
        for pin in pins {
            if !self.pins.contains(&pin) {
                self.pins.push(pin);
            }
        }
    }

    #[inline]
    pub(crate) fn install(self, state: &ModuleState) {
        if !self.providers.is_empty() || !self.pins.is_empty() {
            state.install_effects(self.providers, self.pins);
        }
    }
}

enum CachedDefinition<'find, Arch: RelocationArch> {
    Symbol(Option<SymDef<'find, Arch>>),
    TlsEntry(VmAddr),
}

pub(crate) struct SymbolCache<'find, Arch: RelocationArch> {
    index: usize,
    symbol: &'find ElfSymbol<Arch::Layout>,
    name: &'find [u8],
    definition: CachedDefinition<'find, Arch>,
}

impl<'find, Arch: RelocationArch> SymbolCache<'find, Arch> {
    pub(crate) fn lookup<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        core: &ElfCore<D, Arch, R, Tls>,
        resolver: &'find SymbolResolver<'find, Arch>,
        symbols: SymbolTableView<'find, Arch::Layout>,
        index: usize,
    ) -> Self {
        let entry = symbols.entry(index);
        let definition = if Tls::OVERRIDE_TLS_GET_ADDR && entry.name() == TLS_GET_ADDR_SYMBOL {
            CachedDefinition::TlsEntry(
                core.domain()
                    .id()
                    .tls_entry()
                    .expect("TLS entry override requires a TLS-enabled domain"),
            )
        } else {
            CachedDefinition::Symbol(resolver.find(&entry))
        };
        Self {
            index,
            symbol: entry.symbol(),
            name: entry.name(),
            definition,
        }
    }

    pub(crate) fn resolve(
        &self,
        local: &impl Module<Arch>,
    ) -> Result<(Option<VmAddr>, BindingEffect)> {
        match &self.definition {
            CachedDefinition::TlsEntry(addr) => Ok((Some(*addr), BindingEffect::default())),
            CachedDefinition::Symbol(Some(definition)) => {
                Ok((Some(definition.resolve(local)?), definition.effect(local)))
            }
            CachedDefinition::Symbol(None) => Ok((None, BindingEffect::default())),
        }
    }
}

/// Internal context for managing relocation state and handlers.
pub(crate) struct RelocHelper<
    'find,
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
    Obs: ?Sized,
    Memory = &'find ElfSegments<R>,
> {
    pub(crate) core: &'find ElfCore<D, Arch, R, Tls>,
    resolver: &'find SymbolResolver<'find, Arch>,
    symbol_cache: Option<SymbolCache<'find, Arch>>,
    pub(crate) split_tlsdesc: BTreeMap<(usize, isize), TlsDescBinding>,
    bindings: BindingDeps,
    symbols: SymbolTableView<'find, Arch::Layout>,
    memory: Memory,
    pub(crate) observer: &'find mut Obs,
}

impl<'find, D, Arch, R, Tls, Obs, Memory> RelocHelper<'find, D, Arch, R, Tls, Obs, Memory>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
    Obs: RelocationObserver<Arch> + ?Sized,
    Memory: ImageMemory,
{
    pub(crate) fn new(
        core: &'find ElfCore<D, Arch, R, Tls>,
        resolver: &'find SymbolResolver<'find, Arch>,
        bindings: BindingDeps,
        symbols: SymbolTableView<'find, Arch::Layout>,
        memory: Memory,
        observer: &'find mut Obs,
    ) -> Self {
        Self {
            core,
            resolver,
            symbol_cache: None,
            split_tlsdesc: Default::default(),
            bindings,
            symbols,
            memory,
            observer,
        }
    }

    #[inline]
    pub(crate) fn into_bindings(self) -> BindingDeps {
        self.bindings
    }

    #[inline]
    pub(crate) fn memory(&self) -> &Memory {
        &self.memory
    }

    #[inline]
    fn event<'a>(
        &'a mut self,
        rel: &'a ElfRelType<Arch>,
        place: VmAddr,
    ) -> (RelocationEvent<'a, D, Arch, R, Tls>, &'a mut Obs) {
        let event = RelocationEvent::new(
            self.core,
            rel,
            place,
            &self.memory,
            self.resolver,
            &mut self.bindings,
            self.symbols,
        );
        (event, self.observer)
    }

    #[inline]
    pub(crate) fn handle_pre(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
    ) -> Result<HandleResult> {
        let (mut event, observer) = self.event(rel, place);
        observer.on_relocation_pre(&mut event)
    }

    #[cfg(feature = "object")]
    #[inline]
    pub(crate) fn handle_post(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
    ) -> Result<HandleResult> {
        let (mut event, observer) = self.event(rel, place);
        observer.on_relocation_post(&mut event)
    }

    pub(crate) fn relocate_custom_tlsdesc(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
        desc: &TlsDescBinding,
    ) -> Result<TlsRelocOutcome> {
        let (mut event, _) = self.event(rel, place);
        event.tls_descriptor = Some(desc);
        Ok(match Arch::relocate_custom(&mut event)? {
            HandleResult::Handled => TlsRelocOutcome::Applied,
            HandleResult::Unhandled => TlsRelocOutcome::Failed(RelocReason::Unsupported),
        })
    }

    #[inline]
    pub(crate) fn handle_fallback(
        &mut self,
        rel: &ElfRelType<Arch>,
        place: VmAddr,
        reason: RelocReason,
    ) -> Result<()> {
        let (mut event, observer) = self.event(rel, place);
        if matches!(reason, RelocReason::Unsupported)
            && !Arch::is_tlsdesc(rel.r_type())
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
    pub(crate) fn reloc_error(&self, rel: &ElfRelType<Arch>, reason: RelocReason) -> Error {
        let r_type_str = Arch::rel_type_to_str(rel.r_type());
        let r_sym = rel.r_symbol();
        if unlikely(r_sym == 0) {
            relocate_context_error(self.core.name(), r_type_str, None, reason)
        } else {
            relocate_context_error(
                self.core.name(),
                r_type_str,
                Some(self.symbols.entry(r_sym).name()),
                reason,
            )
        }
    }

    #[inline]
    pub(crate) fn symbol_entry(&self, rel: &ElfRelType<Arch>) -> SymbolEntry<'find, Arch::Layout> {
        self.symbols.entry(rel.r_symbol())
    }

    #[inline]
    pub(crate) fn find_symdef<'a>(
        &'a self,
        symbol: &SymbolEntry<'a, Arch::Layout>,
    ) -> Option<SymDef<'a, Arch>> {
        self.resolver.find(symbol)
    }

    #[inline]
    pub(crate) fn find_copy_symdef<'a>(
        &'a self,
        symbol: &SymbolEntry<'a, Arch::Layout>,
    ) -> Option<(SymDef<'a, Arch>, BindingEffect)> {
        self.resolver.find_copy(symbol)
    }

    #[inline]
    pub(crate) fn record_binding(&mut self, effect: BindingEffect) {
        self.bindings.record(effect);
    }

    #[inline]
    pub(crate) fn bind_symbol_addr(&mut self, rel: &ElfRelType<Arch>) -> Result<Option<VmAddr>> {
        // Cache only ordinary bindings within this module's fixed lookup scope.
        // The definition depends on the symbol, not the relocation type.
        // COPY and TLS lookups use their separate paths. Keep the definition,
        // not its address: IFUNC and custom address resolvers still run per site.
        if self
            .symbol_cache
            .as_ref()
            .is_none_or(|cached| cached.index != rel.r_symbol())
        {
            self.symbol_cache = Some(SymbolCache::lookup(
                self.core,
                self.resolver,
                self.symbols,
                rel.r_symbol(),
            ));
        }
        let cached = self.symbol_cache.as_ref().unwrap();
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
