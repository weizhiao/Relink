use super::{
    context::LinkContext,
    driver::Linker,
    resolve::ResolveContext,
    resolver::{KeyResolver, ResolvedKey},
    session::{CommitResult, PendingDynamic, PublishSession, ResolveSession, StagedModule},
    storage::{ContextId, EntryModule, LeaseError, ModuleId, ModuleKey, ModuleLease, ModuleSlot},
};
use crate::{
    ByteRepr, Error, LinkContextError, LinkerError, Loader, Result,
    arch::NativeArch,
    elf::ElfRelType,
    image::{CoreRuntimeModule, GlobalScope, ModuleScope, RawDynamic},
    lazy::LazyBinder,
    memory::RegionAccess,
    observer::{LoadObserver, RelocationObserver},
    os::Mmap,
    relocation::{LookupOrder, RelocationArch, SymbolRegistry},
    sync::Arc,
    tls::TlsResolver,
};
use alloc::{boxed::Box, vec::Vec};
use core::fmt;

enum RootInput<'cfg, Arch: RelocationArch, Raw> {
    Resolved(ResolvedKey<'cfg, Arch>),
    Mapped(Raw),
}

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
    /// Looks up an existing module without acquiring it or registering aliases.
    ///
    /// If no key matches, the resolver may open the input to identify its source.
    pub fn resolve_committed<Meta, Tls: TlsResolver<Arch>>(
        &self,
        context: &LinkContext<Meta, Arch, Tls>,
        root: R::Root,
    ) -> Result<Option<ModuleId>>
    where
        R: KeyResolver<Arch>,
    {
        let caller = self
            .caller
            .map(|id| context.committed.module_slot(id))
            .transpose()?;
        let resolver = &self.linker.resolver;
        if let Some(id) = context.module_id(resolver.root_key(&root)) {
            return Ok(Some(id));
        }
        let resolved = context.committed.resolve_root(
            root,
            caller,
            context.search_paths.tokens(),
            resolver,
        )?;
        let (kind, _, _) = resolved.into_parts();
        Ok(context
            .committed
            .module_for_source(kind.source_id())
            .map(|slot| context.committed.make_module_id(slot)))
    }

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
    RelocBinder: LazyBinder<Arch>,
{
    /// Loads and initializes a root and its dependencies. Reusing a root
    /// acquires another lease without rerunning its constructors.
    ///
    /// # Errors
    /// If initialization fails, the linker rolls back publication. Rollback
    /// cannot undo external effects of code that has already run.
    ///
    /// # Panics
    /// Overlapping module ranges panic during [`RelocatedLoad::publish`].
    ///
    /// # Safety
    /// The root and its dependencies must be valid for the target ABI.
    /// Their resolvers, constructors and finalizers must be safe to execute,
    /// including during rollback and unloading. All requirements of
    /// [`Self::relocate`] apply to the group.
    pub unsafe fn load<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        root: Resolver::Root,
    ) -> Result<LoadResult>
    where
        Meta: Default,
    {
        let prepared = self.prepare_load(context, root)?;
        unsafe { self.finish_load(context, prepared) }
    }

    unsafe fn finish_load<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        prepared: PreparedLoad<D, Arch, M::Region, Tls>,
    ) -> Result<LoadResult>
    where
        Meta: Default,
    {
        let relocated = unsafe { self.relocate(prepared)? };
        let published = relocated.publish(context)?;
        match published.initialize() {
            Ok(result) => Ok(result),
            Err(failed) => Err(failed.rollback(context)?),
        }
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
        if let Some(prepared) = PreparedLoad::visible(context, key) {
            return Ok(prepared);
        }
        let key = ModuleKey::from(key);
        let resolved = context.committed.resolve_root(
            root,
            caller,
            context.search_paths.tokens(),
            &self.linker.resolver,
        )?;
        self.prepare_graph(context, caller, key, RootInput::Resolved(resolved))
    }

    /// Loads a pre-mapped root and its dependencies as in [`Self::load`].
    /// If `key` already names a visible module, the linker reuses it and drops `raw`.
    ///
    /// # Panics
    /// Overlapping module ranges panic during [`RelocatedLoad::publish`].
    ///
    /// # Safety
    /// Uphold [`Self::load`]'s requirements and keep borrowed mappings valid
    /// through finalization.
    pub unsafe fn load_mapped<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        key: ModuleKey,
        raw: RawDynamic<D, Arch, M::Region, Tls>,
    ) -> Result<LoadResult>
    where
        Meta: Default,
    {
        let prepared = self.prepare_mapped(context, key, raw)?;
        unsafe { self.finish_load(context, prepared) }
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

        self.prepare_graph(context, caller, key, RootInput::Mapped(raw))
    }

    fn prepare_graph<Meta, Tls: TlsResolver<Arch>>(
        &mut self,
        context: &mut LinkContext<Meta, Arch, Tls>,
        caller: Option<ModuleSlot>,
        key: ModuleKey,
        input: RootInput<'_, Arch, RawDynamic<D, Arch, M::Region, Tls>>,
    ) -> Result<PreparedLoad<D, Arch, M::Region, Tls>> {
        let linker = self.linker;
        let mut session = ResolveSession::new(context.committed.reservation_returns());
        let tokens = context.search_paths.tokens().clone();
        let mut loader = linker
            .loader
            .run(context.domain.clone())
            .with_search_path_pool(&mut context.search_paths)
            .with_observer(&mut self.observer);
        let mut resolve_context = ResolveContext::new(&mut context.committed, &mut session, tokens);
        let root = match input {
            RootInput::Resolved(resolved) => {
                resolve_context.stage(key, resolved, caller, &mut loader)?
            }
            RootInput::Mapped(raw) => resolve_context.stage_mapped(key, raw, caller),
        };
        let scope = resolve_context.resolve_graph(root, &mut loader, &linker.resolver)?;
        Ok(PreparedLoad::new(root, session, context, scope))
    }

    /// Relocates a prepared module group without borrowing its link context.
    ///
    /// IFUNC and IRELATIVE resolvers may run here. Constructors run later in
    /// [`PublishedLoad::initialize`].
    ///
    /// # Safety
    /// Apply the [relocation requirements](crate::relocation::RelocatorRun::relocate)
    /// to each image in the group.
    /// Prevent providers from unloading while the group uses them, including
    /// between stages, during lazy binding and through finalization.
    pub unsafe fn relocate<Tls: TlsResolver<Arch>>(
        &mut self,
        prepared: PreparedLoad<D, Arch, M::Region, Tls>,
    ) -> Result<RelocatedLoad<Arch>> {
        let PreparedLoad {
            context,
            root,
            mut session,
            relocation,
        } = prepared;
        let mut ready = Vec::new();
        let mut lazy_scope = None;

        if let Some(PreparedRelocation {
            local,
            global,
            symbols,
        }) = relocation
        {
            let order = &mut self.scratch_order;
            session.build_lifecycle_order(root, order);
            ready.reserve(order.len());
            for id in order.drain(..) {
                let Some(PendingDynamic {
                    entry_key,
                    raw,
                    direct_deps,
                }) = session.dynamics.remove(&id)
                else {
                    let entry = session.modules.remove(&id).expect("missing staged module");
                    ready.push((id, entry));
                    continue;
                };
                let run = self
                    .linker
                    .relocator
                    .run(raw)
                    .with_scope(local.clone())?
                    .with_global_scope(&global)?
                    .with_lookup_order(self.lookup_order)
                    .with_observer(&mut self.observer);
                let loaded = unsafe { run.relocate_for_linker(&symbols)? };
                let (module, scope) = loaded.into_linker_parts();
                let lazy = scope.is_some();
                lazy_scope = lazy_scope.or(scope);
                ready.push((
                    id,
                    StagedModule {
                        entry_key,
                        module: EntryModule::Managed(module),
                        direct_deps,
                        lazy,
                    },
                ));
            }
        }

        Ok(RelocatedLoad {
            context,
            root,
            session: session.into_publish(ready, lazy_scope),
        })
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
        session.track_committed(context.committed.make_module_id(root));
        Some(Self::new(root, session, context, None))
    }

    fn new<Meta>(
        root: ModuleSlot,
        session: ResolveSession<D, Arch, R, Tls>,
        context: &LinkContext<Meta, Arch, Tls>,
        scope: Option<ModuleScope<Arch>>,
    ) -> Self {
        let relocation = scope.map(|local| PreparedRelocation {
            local,
            global: context.global.clone(),
            symbols: Arc::clone(&context.symbols),
        });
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
    /// Modules become visible to recursive loads immediately. Complete the
    /// returned [`PublishedLoad`] by initializing it or rolling it back.
    ///
    /// # Errors
    /// Rejects a different context, changed dependencies or conflicting sources.
    ///
    /// # Panics
    /// Overlapping module address ranges panic during publication and may
    /// leave the context partially updated.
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

/// The root lease and the modules newly published by one successful load.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "release or pin the root lease"]
pub struct LoadResult {
    /// One acquisition of the root, even when the root was already loaded.
    /// Pass this to [`LinkContext::release`] or [`LinkContext::pin`].
    pub lease: ModuleLease,
    /// New module IDs in [publication order](LinkContext::load_order).
    /// Empty for a reused root. Use [`LinkContext::load_group`] for the full group.
    pub modules: Box<[ModuleId]>,
}

/// A published module group awaiting initialization.
///
/// Call [`Self::initialize`] or [`Self::rollback`]. Dropping this value leaves
/// the modules published and the root acquired. If initialization fails, call
/// [`FailedLoad::rollback`] in the original context before continuing.
#[must_use = "a published load must be initialized or rolled back"]
pub struct PublishedLoad<Arch: RelocationArch = NativeArch> {
    lease: ModuleLease,
    modules: Box<[ModuleId]>,
    pins: Box<[ModuleSlot]>,
    initializers: Box<[Arc<dyn CoreRuntimeModule<Arch>>]>,
}

impl<Arch> fmt::Debug for PublishedLoad<Arch>
where
    Arch: RelocationArch,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedLoad")
            .field("root_id", &self.lease.id())
            .field("modules", &self.modules())
            .field("pending_initializers", &self.initializers.len())
            .finish()
    }
}

impl<Arch: RelocationArch> PublishedLoad<Arch> {
    /// Returns the published root module ID.
    #[inline]
    pub const fn id(&self) -> ModuleId {
        self.lease.id()
    }

    /// Returns the new module IDs in [publication order](LinkContext::load_order).
    #[inline]
    pub fn modules(&self) -> &[ModuleId] {
        &self.modules
    }

    /// Runs initializers for newly loaded images in publication order.
    ///
    /// # Errors
    /// Stops at the first error and returns the still-published group as a
    /// [`FailedLoad`]. Dropping it does not roll back the publication.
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
        Ok(LoadResult {
            lease: self.lease,
            modules: self.modules,
        })
    }

    /// Releases this publication and finalizes modules that become unreachable.
    /// A rejecting context returns the publication so rollback can be retried.
    pub fn rollback<Meta, Tls: TlsResolver<Arch>>(
        self,
        context: &mut LinkContext<Meta, Arch, Tls>,
    ) -> core::result::Result<(), LeaseError<Self>> {
        context
            .detach(self.lease, &self.pins)
            .map(drop)
            .map_err(|rejected| LeaseError {
                error: rejected.error,
                acquisition: Self {
                    lease: rejected.acquisition,
                    ..self
                },
            })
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
            .field("root_id", &self.load.id())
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
