use super::{
    context::LinkContext,
    driver::{Linker, LoadResult},
    resolve::ResolveContext,
    resolver::KeyResolver,
    session::{CommitResult, LoadSession, PublishSession, ResolveSession},
    storage::{ContextId, LeaseError, ModuleId, ModuleKey, ModuleLease, ModuleSlot},
};
use crate::{
    ByteRepr, Error, LinkContextError, LinkerError, Loader, Result,
    arch::NativeArch,
    elf::ElfRelType,
    image::{GlobalScope, LocalScope, Module, ModuleHandle, ModuleScope, RawDynamic},
    lazy::LazyBinder,
    memory::RegionAccess,
    observer::{LinkerObserver, LinkerRelocationEvent, LoadObserver, RelocationObserver},
    os::Mmap,
    relocation::{LookupOrder, RelocationArch, SymbolRegistry},
    sync::Arc,
    tls::TlsResolver,
};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt, mem};

/// Per-run linker state.
///
/// A [`Linker`] owns reusable configuration. `LinkerRun` owns scratch storage
/// used while resolving and relocating one sequence of loads.
pub struct LinkerRun<'run, Arch: RelocationArch, L, R, RelocBinder, Obs = ()> {
    pub(super) linker: &'run Linker<Arch, L, R, RelocBinder>,
    pub(super) observer: Obs,
    pub(super) caller: Option<ModuleId>,
    pub(super) lookup_order: LookupOrder,
    pub(super) scratch_order: Vec<ModuleSlot>,
}

impl<'run, Arch, L, R, RelocBinder, Obs> LinkerRun<'run, Arch, L, R, RelocBinder, Obs>
where
    Arch: RelocationArch,
{
    /// Sets the observer used by this linker run.
    #[inline]
    pub fn with_observer<NewObs>(
        self,
        observer: NewObs,
    ) -> LinkerRun<'run, Arch, L, R, RelocBinder, NewObs> {
        LinkerRun {
            linker: self.linker,
            observer,
            caller: self.caller,
            lookup_order: self.lookup_order,
            scratch_order: self.scratch_order,
        }
    }

    /// Sets symbol-scope precedence for modules relocated by this run.
    #[inline]
    pub fn with_lookup_order(mut self, order: LookupOrder) -> Self {
        self.lookup_order = order;
        self
    }

    /// Sets the module whose search context is used to resolve roots.
    #[inline]
    pub fn with_caller(mut self, caller: impl Into<Option<ModuleId>>) -> Self {
        self.caller = caller.into();
        self
    }
}

impl<'run, D, Arch, M, Resolver, RelocBinder, Obs>
    LinkerRun<'run, Arch, Loader<D, Arch, M>, Resolver, RelocBinder, Obs>
where
    D: Default + Send + Sync + 'static,
    Arch: RelocationArch,
    M: Mmap,
    ElfRelType<Arch>: ByteRepr,
    Obs: LoadObserver<D, Arch> + RelocationObserver<Arch>,
    Resolver: KeyResolver<Arch>,
    RelocBinder: LazyBinder<Arch> + Clone,
{
    /// Loads, commits, and initializes one module and its dependency group.
    ///
    /// Initialization failure is rolled back before the error is returned. Use
    /// the staged API when the caller needs to choose another failure policy.
    pub fn load<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        root: Resolver::Root,
    ) -> Result<LoadResult>
    where
        Meta: Default,
        Obs: LinkerObserver<D, Arch, M::Region, Tls>,
    {
        let prepared = self.prepare_load(context, root)?;
        self.finish_load(context, prepared)
    }

    fn finish_load<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        prepared: PreparedLoad<D, Arch, M::Region, Tls>,
    ) -> Result<LoadResult>
    where
        Meta: Default,
        Obs: LinkerObserver<D, Arch, M::Region, Tls>,
    {
        let relocated = self.relocate(prepared)?;
        let published = relocated.publish(context)?;
        match published.initialize() {
            Ok(result) => Ok(result),
            Err(failed) => Err(failed.rollback(context)?),
        }
    }

    /// Resolves `root` and returns its committed identity without loading it.
    pub fn resolve_committed<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        root: Resolver::Root,
    ) -> Result<Option<ModuleId>> {
        let caller = self
            .caller
            .map(|id| context.committed.module_slot(id))
            .transpose()?;
        let key = ModuleKey::from(self.linker.resolver.root_key(&root));
        let existing = context.module_id(&key).or_else(|| {
            let canonical = self.linker.resolver.normalize_key(&key);
            (canonical != key.as_ref())
                .then(|| context.module_id(canonical))
                .flatten()
        });
        if let Some(id) = existing {
            context.add_alias(id, key)?;
            return Ok(Some(id));
        }

        let slot = {
            let mut session: ResolveSession<D, Arch, M::Region, Tls> =
                ResolveSession::new(context.committed.reservation_returns());
            let tokens = context.search_paths.tokens().clone();
            let resolve_context = ResolveContext::new(&mut context.committed, &mut session, tokens);
            resolve_context.resolve_committed_root(root, caller, &self.linker.resolver)?
        };
        let Some(slot) = slot else {
            return Ok(None);
        };
        let id = context.committed.make_module_id(slot);
        context.add_alias(id, key)?;
        Ok(Some(id))
    }

    fn visible_root<Meta, Tls: TlsResolver<Arch>>(
        &self,
        context: &LinkContext<Meta, Arch, Tls>,
        key: &[u8],
    ) -> Option<PreparedLoad<D, Arch, M::Region, Tls>> {
        PreparedLoad::visible(context, key).or_else(|| {
            let canonical = self.linker.resolver.normalize_key(key);
            (canonical != key)
                .then(|| PreparedLoad::visible(context, canonical))
                .flatten()
        })
    }

    /// Resolves and maps one module group without executing target code.
    pub fn prepare_load<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        root: Resolver::Root,
    ) -> Result<PreparedLoad<D, Arch, M::Region, Tls>> {
        let caller = self
            .caller
            .map(|id| context.committed.module_slot(id))
            .transpose()?;
        let key = self.linker.resolver.root_key(&root);
        if let Some(prepared) = self.visible_root(context, key) {
            return Ok(prepared);
        }
        let key = ModuleKey::from(key);
        let linker = self.linker;
        let mut session = ResolveSession::new(context.committed.reservation_returns());
        let tokens = context.search_paths.tokens().clone();
        let mut loader = linker
            .loader
            .run(context.domain.clone())
            .with_search_path_pool(&mut context.search_paths)
            .with_observer(&mut self.observer);
        let mut resolve_context = ResolveContext::new(&mut context.committed, &mut session, tokens);
        let root =
            resolve_context.resolve_root(root, key, caller, &mut loader, &linker.resolver)?;
        Ok(PreparedLoad::new(root, session, context))
    }

    /// Loads, commits, and initializes a pre-mapped root dynamic image.
    ///
    /// Initialization failure is rolled back before the error is returned.
    pub fn load_mapped<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        key: ModuleKey,
        raw: RawDynamic<D, Arch, M::Region, Tls>,
    ) -> Result<LoadResult>
    where
        Meta: Default,
        Obs: LinkerObserver<D, Arch, M::Region, Tls>,
    {
        let prepared = self.prepare_mapped(context, key, raw)?;
        self.finish_load(context, prepared)
    }

    /// Resolves dependencies for a pre-mapped root without relocating it.
    pub fn prepare_mapped<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        key: ModuleKey,
        raw: RawDynamic<D, Arch, M::Region, Tls>,
    ) -> Result<PreparedLoad<D, Arch, M::Region, Tls>> {
        context.committed.ensure_domain(raw.domain().id())?;
        let caller = self
            .caller
            .map(|id| context.committed.module_slot(id))
            .transpose()?;
        if let Some(prepared) = PreparedLoad::visible(context, &key) {
            return Ok(prepared);
        }

        let linker = self.linker;
        let mut session = ResolveSession::new(context.committed.reservation_returns());
        let source = raw.state().instance_id().source_id();
        if let Some(root) = context.committed.module_for_source(source) {
            session.track(root, context.committed.generation(root));
            session.bind_key(key, root);
            return Ok(PreparedLoad::new(root, session, context));
        }
        let tokens = context.search_paths.tokens().clone();
        let mut loader = linker
            .loader
            .run(context.domain.clone())
            .with_search_path_pool(&mut context.search_paths)
            .with_observer(&mut self.observer);
        let mut resolve_context = ResolveContext::new(&mut context.committed, &mut session, tokens);
        let root = resolve_context.stage_dynamic(key, raw, caller);
        resolve_context.resolve_graph(root, &mut loader, &linker.resolver)?;
        Ok(PreparedLoad::new(root, session, context))
    }

    /// Relocates a prepared module group without borrowing its link context.
    pub fn relocate<Tls: TlsResolver<Arch>>(
        &mut self,
        prepared: PreparedLoad<D, Arch, M::Region, Tls>,
    ) -> Result<RelocatedLoad<Arch>>
    where
        Obs: LinkerObserver<D, Arch, M::Region, Tls>,
    {
        let PreparedLoad {
            context,
            root: root_slot,
            session,
            relocation,
        } = prepared;

        let mut session = LoadSession::from_resolve(session);

        if let Some(relocation) = relocation {
            self.relocate_pending_modules(
                root_slot,
                &relocation.local,
                &relocation.global,
                &relocation.symbols,
                &mut session,
            )?;
        }

        Ok(RelocatedLoad {
            context,
            root: root_slot,
            session: session.into_publish(),
        })
    }

    fn relocate_pending_modules<Tls: TlsResolver<Arch>>(
        &mut self,
        root: ModuleSlot,
        local: &ModuleScope<Arch>,
        global: &GlobalScope<Arch>,
        symbols: &Arc<SymbolRegistry<Arch>>,
        session: &mut LoadSession<D, Arch, M::Region, Tls>,
    ) -> Result<()>
    where
        Obs: LinkerObserver<D, Arch, M::Region, Tls>,
    {
        let mut order = mem::take(&mut self.scratch_order);
        session.build_lifecycle_order(root, &mut order);
        let retained = session.build_retained_scopes(root, local, &order);
        let result = (|| {
            for (id, retained) in order.drain(..).zip(retained) {
                if let Some(entry) = session.take_pending_dynamic(id) {
                    let (key, raw, direct_deps) = entry.into_parts();
                    let direct_deps =
                        direct_deps.expect("missing resolved dependencies while relocating");
                    let mut event = LinkerRelocationEvent::new(
                        raw,
                        LocalScope::new([local.clone()], retained.clone())?,
                    );
                    self.observer.on_relocation(&mut event)?;
                    let (raw, scope) = event.into_parts();
                    let loaded = self
                        .linker
                        .relocator
                        .run_with_local_scope(raw, scope)?
                        .with_global_scope(global)?
                        .with_lookup_order(self.lookup_order)
                        .symbol_registry(Arc::clone(symbols))
                        .with_observer(&mut self.observer)
                        .relocate()?;
                    session.push_ready(id, key, loaded, direct_deps, retained);
                } else {
                    session.mark_module_ready(id, retained);
                }
            }
            Ok(())
        })();

        self.scratch_order = order;
        result
    }
}

/// A resolved and mapped load transaction that has not executed relocation.
#[must_use = "a prepared load must be relocated or dropped"]
pub struct PreparedLoad<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> = (),
> {
    context: ContextId,
    root: ModuleSlot,
    session: ResolveSession<D, Arch, R, Tls>,
    relocation: Option<PreparedRelocation<Arch>>,
}

struct PreparedRelocation<Arch: RelocationArch> {
    local: ModuleScope<Arch>,
    global: GlobalScope<Arch>,
    symbols: Arc<SymbolRegistry<Arch>>,
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    PreparedLoad<D, Arch, R, Tls>
{
    fn visible<Meta>(
        context: &LinkContext<Meta, Arch, Tls>,
        key: impl AsRef<[u8]>,
    ) -> Option<Self> {
        let root = context.committed.module_for_key(key)?;
        let mut session = ResolveSession::new(context.committed.reservation_returns());
        session.track(root, context.committed.generation(root));
        Some(Self::new(root, session, context))
    }

    fn new<Meta>(
        root: ModuleSlot,
        session: ResolveSession<D, Arch, R, Tls>,
        context: &LinkContext<Meta, Arch, Tls>,
    ) -> Self {
        let relocation = if session.pending_is_empty() {
            None
        } else {
            let local = session.build_scope(context);
            Some(PreparedRelocation {
                local,
                global: context.global.clone(),
                symbols: Arc::clone(&context.symbols),
            })
        };
        Self {
            context: context.context_id(),
            root,
            session,
            relocation,
        }
    }
}

/// A relocated load transaction ready to publish into its original context.
#[must_use = "a relocated load must be published or dropped"]
pub struct RelocatedLoad<Arch: RelocationArch = NativeArch> {
    context: ContextId,
    root: ModuleSlot,
    session: PublishSession<Arch>,
}

impl<Arch: RelocationArch> RelocatedLoad<Arch> {
    /// Publishes this relocated module group into its original context.
    ///
    /// Published modules are visible to recursive loads but remain
    /// transactional until their initializers complete.
    pub fn publish<Meta, Tls: TlsResolver<Arch>>(
        self,
        context: &mut LinkContext<Meta, Arch, Tls>,
    ) -> Result<PublishedLoad<Arch>>
    where
        Meta: Default,
    {
        if context.context_id() != self.context {
            return Err(LinkerError::context(LinkContextError::ContextMismatch {
                expected: self.context,
                actual: context.context_id(),
            })
            .into());
        }

        let initializers = self.session.initializers();
        let CommitResult { modules, pins } = self
            .session
            .commit_into(&mut context.committed, self.root)?;
        let root_id = context.committed.make_module_id(self.root);
        let lease = context.acquire(root_id)?;
        Ok(PublishedLoad {
            lease,
            modules,
            pins,
            initializers,
        })
    }
}

/// A published module group whose initializers have not completed yet.
#[must_use = "a published load must be initialized or rolled back"]
pub struct PublishedLoad<Arch: RelocationArch = NativeArch> {
    lease: ModuleLease,
    modules: Box<[ModuleId]>,
    pins: Box<[ModuleSlot]>,
    initializers: Box<[ModuleHandle<Arch>]>,
}

impl<Arch> fmt::Debug for PublishedLoad<Arch>
where
    Arch: RelocationArch,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedLoad")
            .field("root_id", &self.lease.id())
            .field("modules", &self.modules)
            .field("pending_initializers", &self.initializers.len())
            .finish()
    }
}

impl<Arch: RelocationArch> PublishedLoad<Arch> {
    /// Returns the published root module id.
    #[inline]
    pub const fn root(&self) -> ModuleId {
        self.lease.id()
    }

    /// Returns module ids published by this load operation in load order.
    #[inline]
    pub fn modules(&self) -> &[ModuleId] {
        &self.modules
    }

    /// Executes module initializers in dependency order.
    pub fn initialize(self) -> core::result::Result<LoadResult, FailedLoad<Arch>> {
        let result = self
            .initializers
            .iter()
            .try_for_each(|module| module.initialize());
        if let Err(error) = result {
            return Err(FailedLoad {
                error: Box::new(error),
                load: self,
            });
        }
        Ok(LoadResult::new(self.lease, self.modules))
    }

    /// Releases this publication and finalizes modules that become unreachable.
    /// A rejecting context returns the publication so rollback can be retried.
    pub fn rollback<Meta, Tls: TlsResolver<Arch>>(
        self,
        context: &mut LinkContext<Meta, Arch, Tls>,
    ) -> core::result::Result<(), LeaseError<Self>> {
        match context.release_with_pins(self.lease, &self.pins) {
            Ok(_) => Ok(()),
            Err(rejected) => Err(LeaseError {
                error: rejected.error,
                acquisition: Self {
                    lease: rejected.acquisition,
                    ..self
                },
            }),
        }
    }
}

/// A published load whose initialization failed.
///
/// Continuing execution requires rolling the load back. Runtimes that treat
/// initialization failure as fatal may inspect the error and terminate.
#[must_use = "a failed load must be rolled back or treated as fatal"]
pub struct FailedLoad<Arch: RelocationArch = NativeArch> {
    error: Box<Error>,
    load: PublishedLoad<Arch>,
}

impl<Arch: RelocationArch> fmt::Debug for FailedLoad<Arch> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedLoad")
            .field("error", &self.error)
            .field("root_id", &self.load.lease.id())
            .finish()
    }
}

impl<Arch: RelocationArch> FailedLoad<Arch> {
    /// Returns the initialization error.
    #[inline]
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// Rolls back the publication and returns the original initialization error.
    /// A rejecting context returns the failed load, including its initialization error.
    pub fn rollback<Meta, Tls: TlsResolver<Arch>>(
        self,
        context: &mut LinkContext<Meta, Arch, Tls>,
    ) -> core::result::Result<Error, LeaseError<Self>> {
        match self.load.rollback(context) {
            Ok(()) => Ok(*self.error),
            Err(rejected) => Err(LeaseError {
                error: rejected.error,
                acquisition: Self {
                    error: self.error,
                    load: rejected.acquisition,
                },
            }),
        }
    }
}
