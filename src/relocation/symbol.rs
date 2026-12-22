use super::LookupOrder;
use super::traits::RelocationArch;
use crate::{
    Result,
    elf::{ElfSymbol, ElfSymbolBind, SymbolEntry, SymbolTableView},
    entity::push_unique,
    hint::unlikely,
    image::{
        ElfCore, ExportTable, Module, ModuleHandle, ModuleInstanceId, ModuleScope, ModuleState,
        SymbolLookup,
    },
    logging,
    memory::{RegionAccess, VmAddr},
    sync::{Arc, Weak},
    tls::TlsResolver,
};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use spin::Mutex;

struct UniqueDef<Arch: RelocationArch> {
    symbol: Arc<ElfSymbol<Arch::Layout>>,
    source: Weak<dyn Module<Arch>>,
}

/// GNU unique symbol state shared by one linker context.
pub(crate) struct SymbolRegistry<Arch: RelocationArch> {
    unique: Mutex<BTreeMap<Box<[u8]>, UniqueDef<Arch>>>,
    pending_pins: Mutex<Vec<ModuleInstanceId>>,
}

impl<Arch: RelocationArch> SymbolRegistry<Arch> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            unique: Mutex::new(BTreeMap::new()),
            pending_pins: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    pub(crate) fn queue_pin(&self, provider: ModuleInstanceId) {
        push_unique(&mut self.pending_pins.lock(), provider);
    }

    #[inline]
    pub(crate) fn take_pending_pins(&self) -> Vec<ModuleInstanceId> {
        core::mem::take(&mut *self.pending_pins.lock())
    }

    fn resolve_unique<'lib>(
        &self,
        name: &[u8],
        symbol: &ElfSymbol<Arch::Layout>,
        source: &ModuleHandle<Arch>,
    ) -> SymDef<'lib, Arch> {
        let mut defs = self.unique.lock();
        let (symbol, source) = if let Some((symbol, source)) =
            defs.get(name).and_then(|definition| {
                definition
                    .source
                    .upgrade()
                    .map(ModuleHandle::from_shared)
                    .map(|source| (Arc::clone(&definition.symbol), source))
            }) {
            (symbol, source)
        } else {
            let symbol = Arc::new(symbol.clone());
            defs.insert(
                Box::from(name),
                UniqueDef {
                    symbol: Arc::clone(&symbol),
                    source: source.downgrade(),
                },
            );
            (symbol, source.clone())
        };
        SymDef::Unique { symbol, source }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct BindingEffect {
    pub(crate) provider: Option<ModuleInstanceId>,
    pin: Option<ModuleInstanceId>,
}

impl BindingEffect {
    pub(crate) fn from_provider(provider: ModuleInstanceId) -> Self {
        Self {
            provider: Some(provider),
            pin: None,
        }
    }

    #[inline]
    pub(crate) const fn pin(self) -> Option<ModuleInstanceId> {
        self.pin
    }
}

/// Providers and pins in first-seen order, each without duplicates.
#[derive(Default)]
pub(crate) struct BindingDeps {
    providers: Vec<ModuleInstanceId>,
    pins: Vec<ModuleInstanceId>,
}

impl BindingDeps {
    pub(crate) fn is_empty(&self) -> bool {
        self.providers.is_empty() && self.pins.is_empty()
    }

    pub(crate) fn providers(&self) -> &[ModuleInstanceId] {
        &self.providers
    }

    pub(crate) fn pins(&self) -> &[ModuleInstanceId] {
        &self.pins
    }

    pub(crate) fn pin(&mut self, id: ModuleInstanceId) {
        push_unique(&mut self.pins, id);
    }

    #[inline]
    pub(crate) fn record(&mut self, local: &ModuleState, effect: BindingEffect) {
        if let Some(provider) = effect.provider
            && provider != local.instance_id()
        {
            push_unique(&mut self.providers, provider);
        }
        // GNU unique symbols can pin the requester itself.
        if let Some(pin) = effect.pin {
            self.pin(pin);
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        fn merge_unique(dst: &mut Vec<ModuleInstanceId>, src: Vec<ModuleInstanceId>) {
            if dst.is_empty() {
                *dst = src;
                return;
            }

            // The incoming IDs are unique, so only the original prefix can overlap.
            let existing = dst.len();
            for id in src {
                if !dst[..existing].contains(&id) {
                    dst.push(id);
                }
            }
        }

        merge_unique(&mut self.providers, other.providers);
        merge_unique(&mut self.pins, other.pins);
    }
}

/// A symbol definition found during relocation.
///
/// Local definitions are relative to the resolver's requesting module.
/// Supply that same module when using the definition.
pub(crate) enum SymDef<'lib, Arch: RelocationArch> {
    /// An ordinary definition from the exact requesting module.
    Local {
        symbol: &'lib ElfSymbol<Arch::Layout>,
    },
    Defined {
        symbol: &'lib ElfSymbol<Arch::Layout>,
        source: &'lib dyn Module<Arch>,
    },
    Unique {
        symbol: Arc<ElfSymbol<Arch::Layout>>,
        source: ModuleHandle<Arch>,
    },
    WeakUndef,
}

impl<'lib, Arch: RelocationArch> SymDef<'lib, Arch> {
    #[inline]
    pub(crate) fn defined(
        symbol: &'lib ElfSymbol<Arch::Layout>,
        source: &'lib dyn Module<Arch>,
    ) -> Self {
        Self::Defined { symbol, source }
    }

    #[inline]
    pub(crate) fn definition<'a>(
        &'a self,
        local: &'a dyn Module<Arch>,
    ) -> Option<(&'a ElfSymbol<Arch::Layout>, &'a dyn Module<Arch>)> {
        match self {
            Self::Local { symbol } => Some((symbol, local)),
            Self::Defined { symbol, source } => Some((symbol, *source)),
            Self::Unique { symbol, source } => Some((symbol, source.as_ref())),
            Self::WeakUndef => None,
        }
    }

    #[inline]
    pub(crate) fn effect<M: Module<Arch> + ?Sized>(&self, local: &M) -> BindingEffect {
        let state = match self {
            Self::Local { .. } => local.state(),
            Self::Defined { source, .. } => source.state(),
            Self::Unique { source, .. } => source.state(),
            Self::WeakUndef => return BindingEffect::default(),
        };
        let provider = Some(state.instance_id());
        BindingEffect {
            provider,
            pin: if matches!(self, Self::Unique { .. })
                || matches!(self, Self::Local { symbol } if symbol.bind() == ElfSymbolBind::GNU_UNIQUE)
            {
                provider
            } else {
                None
            },
        }
    }

    #[inline]
    pub(crate) const fn is_weak_undef(&self) -> bool {
        matches!(self, Self::WeakUndef)
    }

    #[inline]
    pub(crate) fn resolve<M: Module<Arch> + ?Sized>(&self, local: &M) -> Result<VmAddr> {
        match self {
            Self::Local { symbol } => local.resolve_symbol(symbol),
            Self::Defined { symbol, source } => source.resolve_symbol(symbol),
            Self::Unique { symbol, source } => source.resolve_symbol(symbol),
            Self::WeakUndef => Ok(VmAddr::null()),
        }
    }
}

enum BindingDefinition<'find, Arch: RelocationArch> {
    Symbol(Option<SymDef<'find, Arch>>),
    TlsEntry(VmAddr),
}

pub(crate) struct SymbolBinding<'find, Arch: RelocationArch> {
    pub(super) index: usize,
    pub(super) symbol: &'find ElfSymbol<Arch::Layout>,
    pub(super) name: &'find [u8],
    definition: BindingDefinition<'find, Arch>,
}

impl<'find, Arch: RelocationArch> SymbolBinding<'find, Arch> {
    pub(crate) fn resolve(
        &self,
        local: &impl Module<Arch>,
    ) -> Result<(Option<VmAddr>, BindingEffect)> {
        match &self.definition {
            BindingDefinition::TlsEntry(addr) => Ok((Some(*addr), BindingEffect::default())),
            BindingDefinition::Symbol(Some(definition)) => {
                Ok((Some(definition.resolve(local)?), definition.effect(local)))
            }
            BindingDefinition::Symbol(None) => Ok((None, BindingEffect::default())),
        }
    }
}

/// Resolves symbols through a fixed, ordered set of borrowed module exports.
pub(crate) struct SymbolResolver<'lib, Arch: RelocationArch> {
    source: &'lib ModuleHandle<Arch>,
    search: SymbolSearch<'lib, Arch>,
    modules: Vec<LookupModule<'lib, Arch>>,
}

/// Binding rules shared by batch relocation and a single deferred PLT lookup.
pub(crate) struct SymbolSearch<'lib, Arch: RelocationArch> {
    source: &'lib dyn Module<Arch>,
    registry: Option<&'lib SymbolRegistry<Arch>>,
    symbolic: bool,
}

struct LookupModule<'scope, Arch: RelocationArch> {
    source: &'scope ModuleHandle<Arch>,
    exports: &'scope ExportTable<Arch::Layout>,
    is_source: bool,
}

impl<Arch: RelocationArch> Copy for LookupModule<'_, Arch> {}

impl<Arch: RelocationArch> Clone for LookupModule<'_, Arch> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'lib, Arch> SymbolResolver<'lib, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    pub(crate) fn new(
        source: &'lib ModuleHandle<Arch>,
        scope: &'lib ModuleScope<Arch>,
        global: Option<&'lib ModuleScope<Arch>>,
        registry: Option<&'lib SymbolRegistry<Arch>>,
        symbolic: bool,
        order: LookupOrder,
    ) -> Self {
        let search = SymbolSearch::new(source.as_ref(), registry, symbolic);
        let mut modules = Vec::with_capacity(scope.len() + global.map_or(0, |scope| scope.len()));
        modules.extend(search.ordered_modules(scope, global, order));
        Self {
            source,
            search,
            modules,
        }
    }

    #[inline]
    pub(crate) fn find<'find>(
        &'find self,
        entry: &SymbolEntry<'find, Arch::Layout>,
    ) -> Option<SymDef<'find, Arch>> {
        self.search
            .find_in(entry, self.modules.iter().copied(), || Some(self.source))
    }

    /// Shared by ordinary relocations and explicit observer lookups. Only
    /// the relocation loop caches the result, and only for its fixed scope.
    pub(crate) fn lookup<'a, D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        &'a self,
        core: &ElfCore<D, Arch, R, Tls>,
        symbols: SymbolTableView<'a, Arch::Layout>,
        index: usize,
    ) -> SymbolBinding<'a, Arch> {
        let entry = symbols.entry(index);
        let definition = match core.tls_entry_override(entry.name()) {
            Some(addr) => BindingDefinition::TlsEntry(addr),
            None => BindingDefinition::Symbol(self.find(&entry)),
        };
        SymbolBinding {
            index,
            symbol: entry.symbol(),
            name: entry.name(),
            definition,
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn find_copy<'find>(
        &'find self,
        entry: &SymbolEntry<'find, Arch::Layout>,
    ) -> Option<(SymDef<'find, Arch>, BindingEffect)> {
        let source_id = self.source.source_id();
        let providers = self
            .modules
            .iter()
            .filter(|module| module.source.source_id() != source_id);
        let (symbol, module) = self.search.lookup_in_scope(entry, providers.copied())?;
        let pin = if symbol.bind() != ElfSymbolBind::GNU_UNIQUE {
            None
        } else if let Some(registry) = &self.search.registry {
            registry
                .resolve_unique(entry.name(), entry.symbol(), self.source)
                .effect(self.source.as_ref())
                .pin()
        } else {
            Some(self.source.state().instance_id())
        };
        let definition = SymDef::defined(symbol, module.source.as_ref());
        let mut effect = definition.effect(self.source.as_ref());
        effect.pin = pin;
        Some((definition, effect))
    }
}

impl<'lib, Arch: RelocationArch> SymbolSearch<'lib, Arch> {
    pub(crate) fn new(
        source: &'lib dyn Module<Arch>,
        registry: Option<&'lib SymbolRegistry<Arch>>,
        symbolic: bool,
    ) -> Self {
        Self {
            source,
            registry,
            symbolic,
        }
    }

    fn ordered_modules<'a>(
        &self,
        local: &'a [ModuleHandle<Arch>],
        global: Option<&'a ModuleScope<Arch>>,
        order: LookupOrder,
    ) -> impl Iterator<Item = LookupModule<'a, Arch>> {
        let global = global.map_or(&[][..], |scope| &scope[..]);
        let (first, second) = match order {
            LookupOrder::GlobalFirst => (global, local),
            LookupOrder::LocalFirst => (local, global),
        };
        let source = self.source;
        first.iter().chain(second).map(move |module| LookupModule {
            source: module,
            exports: module.exports(),
            // Wrappers can share state while overriding symbol resolution.
            is_source: core::ptr::eq(module.as_ref(), source),
        })
    }

    pub(crate) fn find_lazy<'find>(
        &self,
        entry: &SymbolEntry<'find, Arch::Layout>,
        local: &'lib [ModuleHandle<Arch>],
        global: Option<&'lib ModuleScope<Arch>>,
        order: LookupOrder,
    ) -> Option<SymDef<'find, Arch>>
    where
        'lib: 'find,
    {
        self.find_in(entry, self.ordered_modules(local, global, order), || {
            local
                .iter()
                .find(|m| core::ptr::eq(m.as_ref(), self.source))
        })
    }

    fn lookup_in_scope<'find>(
        &self,
        entry: &SymbolEntry<'find, Arch::Layout>,
        modules: impl Iterator<Item = LookupModule<'lib, Arch>>,
    ) -> Option<(&'lib ElfSymbol<Arch::Layout>, LookupModule<'lib, Arch>)> {
        let mut lookup = SymbolLookup::from_info(entry.info().clone());
        for module in modules {
            // Definition hints apply only to the exact requesting module.
            lookup.set_symbol_hint(
                module
                    .is_source
                    .then_some(entry.symbol() as *const ElfSymbol<Arch::Layout> as usize),
            );
            if let Some(symbol) = module
                .exports
                .lookup(&mut lookup)
                .filter(|symbol| symbol.is_exported())
            {
                logging::trace!(
                    "binding file [{}] to [{}]: symbol [{}]",
                    self.source.search().name().escape_ascii(),
                    module.source.search().name().escape_ascii(),
                    entry.name().escape_ascii()
                );
                return Some((symbol, module));
            }
        }
        None
    }

    fn bind<'find>(
        &self,
        name: &[u8],
        symbol: &'find ElfSymbol<Arch::Layout>,
        source: &'find ModuleHandle<Arch>,
        is_source: bool,
    ) -> SymDef<'find, Arch> {
        if unlikely(symbol.bind() == ElfSymbolBind::GNU_UNIQUE) {
            self.bind_unique(name, symbol, source)
        } else if is_source {
            SymDef::Local { symbol }
        } else {
            SymDef::defined(symbol, source.as_ref())
        }
    }

    #[cold]
    #[inline(never)]
    fn bind_unique<'find>(
        &self,
        name: &[u8],
        symbol: &'find ElfSymbol<Arch::Layout>,
        source: &'find ModuleHandle<Arch>,
    ) -> SymDef<'find, Arch> {
        if let Some(registry) = &self.registry {
            registry.resolve_unique(name, symbol, source)
        } else {
            SymDef::Unique {
                symbol: Arc::new(symbol.clone()),
                source: source.clone(),
            }
        }
    }

    #[inline(always)]
    fn find_in<'find>(
        &self,
        entry: &SymbolEntry<'find, Arch::Layout>,
        modules: impl Iterator<Item = LookupModule<'lib, Arch>>,
        source_handle: impl FnOnce() -> Option<&'lib ModuleHandle<Arch>>,
    ) -> Option<SymDef<'find, Arch>>
    where
        'lib: 'find,
    {
        let sym = entry.symbol();
        let binds_locally = unlikely(sym.binds_local()) || (self.symbolic && !sym.is_undef());
        if !binds_locally && let Some((symbol, module)) = self.lookup_in_scope(entry, modules) {
            return Some(self.bind(entry.name(), symbol, module.source, module.is_source));
        }
        if sym.is_undef() {
            return Self::weak_undef(sym);
        }
        // Only the unique registry needs an owning handle. A standalone
        // image can resolve its own symbols even during its last Drop.
        if unlikely(sym.bind() == ElfSymbolBind::GNU_UNIQUE)
            && let Some(source) = source_handle()
        {
            return Some(self.bind_unique(entry.name(), sym, source));
        }
        Some(SymDef::Local { symbol: sym })
    }

    #[cold]
    fn weak_undef<'find>(sym: &'find ElfSymbol<Arch::Layout>) -> Option<SymDef<'find, Arch>> {
        if sym.is_weak() {
            debug_assert_eq!(sym.st_value(), 0);
            Some(SymDef::WeakUndef)
        } else {
            None
        }
    }
}
