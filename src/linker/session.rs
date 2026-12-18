use super::ExternalModule;
use super::storage::{
    CommittedStorage, ModuleId, ModuleKey, ModuleSlot, ReservationReturns, StoredEntry,
};
use crate::{
    LinkContextError, LinkerError, Result,
    entity::EntitySet,
    image::{LoadedCore, Module, ModuleHandle, ModuleInstanceId, ModuleScope, RawDynamic},
    input::ModuleSourceId,
    memory::RegionAccess,
    relocation::RelocationArch,
    tls::TlsResolver,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, btree_map::Entry},
    vec::Vec,
};
use core::num::NonZeroUsize;

pub(crate) struct GraphEntry<P> {
    entry_key: ModuleKey,
    payload: P,
    direct_deps: Option<Box<[ModuleSlot]>>,
}

impl<P> GraphEntry<P> {
    #[inline]
    pub(crate) fn payload(&self) -> &P {
        &self.payload
    }

    #[inline]
    pub(crate) fn direct_deps(&self) -> Option<&[ModuleSlot]> {
        self.direct_deps.as_deref()
    }

    #[inline]
    pub(crate) fn set_direct_deps(&mut self, direct_deps: Vec<ModuleSlot>) {
        self.direct_deps = Some(direct_deps.into_boxed_slice());
    }

    #[inline]
    pub(crate) fn into_parts(self) -> (ModuleKey, P, Option<Box<[ModuleSlot]>>) {
        (self.entry_key, self.payload, self.direct_deps)
    }
}

struct StagedModule<Arch: RelocationArch> {
    entry_key: ModuleKey,
    module: ModuleHandle<Arch>,
    managed: bool,
    direct_deps: Box<[ModuleSlot]>,
    lazy: bool,
}

struct StagedSource {
    slot: ModuleSlot,
    loader: Option<ModuleSlot>,
    instance: Option<NonZeroUsize>,
}

struct PendingSources {
    entries: BTreeMap<ModuleSourceId, StagedSource>,
    returns: ReservationReturns,
}

impl PendingSources {
    fn reserve<Meta, Arch: RelocationArch>(
        &mut self,
        committed: &mut CommittedStorage<Meta, Arch>,
        source: ModuleSourceId,
        loader: Option<ModuleSlot>,
    ) -> ModuleSlot {
        if self.entries.is_empty() {
            committed.reclaim_returned_slots();
        }
        let Entry::Vacant(entry) = self.entries.entry(source) else {
            panic!("pending module sources must be unique");
        };
        let slot = committed.alloc_module();
        entry.insert(StagedSource {
            slot,
            loader,
            instance: None,
        });
        slot
    }

    fn disarm(&mut self) {
        self.entries.clear();
    }
}

impl Drop for PendingSources {
    fn drop(&mut self) {
        if !self.entries.is_empty() {
            // A reservation is exclusive until publication or return to the context.
            self.returns
                .lock()
                .extend(self.entries.values().map(|source| source.slot));
        }
    }
}

pub(crate) struct ResolveSession<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
> {
    dynamics: BTreeMap<ModuleSlot, GraphEntry<RawDynamic<D, Arch, R, Tls>>>,
    modules: BTreeMap<ModuleSlot, StagedModule<Arch>>,
    // Only modules already committed at resolution can change before publication.
    guards: Vec<ModuleId>,
    bindings: BTreeMap<ModuleKey, Vec<ModuleSlot>>,
    sources: PendingSources,
    pins: Vec<ModuleSlot>,
}

impl<D: Send + Sync + 'static, Arch, R, Tls> ResolveSession<D, Arch, R, Tls>
where
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    #[inline]
    pub(crate) fn new(returns: ReservationReturns) -> Self {
        Self {
            dynamics: BTreeMap::new(),
            modules: BTreeMap::new(),
            guards: Vec::new(),
            bindings: BTreeMap::new(),
            sources: PendingSources {
                entries: BTreeMap::new(),
                returns,
            },
            pins: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn module_for_key(&self, key: &[u8]) -> Option<ModuleSlot> {
        self.bindings
            .get(key)
            .and_then(|modules| modules.first().copied())
    }

    #[inline]
    pub(crate) fn bind_key(&mut self, key: ModuleKey, module: ModuleSlot) {
        let modules = self.bindings.entry(key).or_default();
        if !modules.contains(&module) {
            modules.push(module);
        }
    }

    #[inline]
    pub(crate) fn module_for_source(&self, id: ModuleSourceId) -> Option<ModuleSlot> {
        self.sources.entries.get(&id).map(|source| source.slot)
    }

    #[inline]
    pub(crate) fn reserve_source<Meta>(
        &mut self,
        committed: &mut CommittedStorage<Meta, Arch>,
        source: ModuleSourceId,
        loader: Option<ModuleSlot>,
    ) -> ModuleSlot {
        self.sources.reserve(committed, source, loader)
    }

    #[inline]
    pub(crate) fn pin(&mut self, slot: ModuleSlot) {
        if !self.pins.contains(&slot) {
            self.pins.push(slot);
        }
    }

    #[inline]
    pub(crate) fn direct_deps(&self, slot: ModuleSlot) -> Option<&[ModuleSlot]> {
        self.dynamics
            .get(&slot)
            .and_then(GraphEntry::direct_deps)
            .or_else(|| {
                self.modules
                    .get(&slot)
                    .map(|entry| entry.direct_deps.as_ref())
            })
    }

    #[inline]
    pub(crate) fn dynamic_payload(&self, slot: ModuleSlot) -> Option<&RawDynamic<D, Arch, R, Tls>> {
        self.dynamics.get(&slot).map(GraphEntry::payload)
    }

    #[inline]
    pub(crate) fn staged_module(&self, slot: ModuleSlot) -> Option<&ModuleHandle<Arch>> {
        self.modules.get(&slot).map(|entry| &entry.module)
    }

    pub(crate) fn loader(&self, slot: ModuleSlot) -> Option<ModuleSlot> {
        let source = self
            .dynamic_payload(slot)
            .map(|raw| raw.state().instance_id().source_id())
            .or_else(|| self.staged_module(slot).map(|module| module.source_id()))?;
        self.sources.entries[&source].loader
    }

    pub(crate) fn set_direct_deps(&mut self, slot: ModuleSlot, direct_deps: Vec<ModuleSlot>) {
        self.dynamics
            .get_mut(&slot)
            .expect("session entry must exist for staged key")
            .set_direct_deps(direct_deps);
    }

    pub(crate) fn set_module_deps(&mut self, slot: ModuleSlot, direct_deps: Box<[ModuleSlot]>) {
        self.modules
            .get_mut(&slot)
            .expect("session entry must exist for a staged module")
            .direct_deps = direct_deps;
    }

    pub(crate) fn stage_dynamic(
        &mut self,
        slot: ModuleSlot,
        entry_key: ModuleKey,
        payload: RawDynamic<D, Arch, R, Tls>,
    ) {
        let previous = self.dynamics.insert(
            slot,
            GraphEntry {
                entry_key,
                payload,
                direct_deps: None,
            },
        );
        debug_assert!(previous.is_none(), "pending dynamic modules must be unique");
    }

    pub(crate) fn stage_module(
        &mut self,
        slot: ModuleSlot,
        entry_key: ModuleKey,
        module: ExternalModule<Arch>,
    ) {
        let previous = self.modules.insert(
            slot,
            StagedModule {
                entry_key,
                module: module.into(),
                managed: false,
                direct_deps: Box::default(),
                lazy: false,
            },
        );
        debug_assert!(previous.is_none(), "pending modules must be unique");
    }

    #[inline]
    pub(crate) fn track_committed(&mut self, id: ModuleId) {
        self.guards.push(id);
    }
}

pub(crate) struct LoadSession<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> = (),
> {
    resolve: ResolveSession<D, Arch, R, Tls>,
    // Relocation appends modules in lifecycle order, which is also the order
    // used for initialization and publication.
    ready_to_commit: Vec<(ModuleSlot, StagedModule<Arch>)>,
    // All images relocated by this transaction share one local lookup order.
    lazy_scope: Option<ModuleScope<Arch>>,
}

pub(crate) struct PublishSession<Arch: RelocationArch> {
    guards: Vec<ModuleId>,
    modules: Vec<(ModuleSlot, StagedModule<Arch>)>,
    lazy_scope: Option<ModuleScope<Arch>>,
    bindings: BTreeMap<ModuleKey, Vec<ModuleSlot>>,
    pending_sources: PendingSources,
    pins: Vec<ModuleSlot>,
}

pub(crate) struct CommitResult {
    pub(crate) modules: Box<[ModuleId]>,
    pub(crate) pins: Box<[ModuleSlot]>,
}

impl<D: Send + Sync + 'static, Arch, R, Tls> LoadSession<D, Arch, R, Tls>
where
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    #[inline]
    pub(crate) fn from_resolve(resolve: ResolveSession<D, Arch, R, Tls>) -> Self {
        let pending_len = resolve.dynamics.len() + resolve.modules.len();
        Self {
            resolve,
            ready_to_commit: Vec::with_capacity(pending_len),
            lazy_scope: None,
        }
    }

    #[inline]
    pub(crate) fn take_pending_dynamic(
        &mut self,
        slot: ModuleSlot,
    ) -> Option<GraphEntry<RawDynamic<D, Arch, R, Tls>>> {
        self.resolve.dynamics.remove(&slot)
    }

    #[inline]
    pub(crate) fn push_ready(
        &mut self,
        slot: ModuleSlot,
        entry_key: ModuleKey,
        loaded: LoadedCore<D, Arch, R, Tls>,
        direct_deps: Box<[ModuleSlot]>,
    ) {
        let (module, scope) = loaded.into_linker_parts();
        let lazy = scope.is_some();
        if self.lazy_scope.is_none() {
            self.lazy_scope = scope;
        }
        self.stage_ready(
            slot,
            StagedModule {
                entry_key,
                module,
                managed: true,
                direct_deps,
                lazy,
            },
        );
    }

    fn stage_ready(&mut self, slot: ModuleSlot, entry: StagedModule<Arch>) {
        let id = entry.module.state().instance_id();
        let source = self
            .resolve
            .sources
            .entries
            .get_mut(&id.source_id())
            .expect("ready module source must be staged");
        debug_assert_eq!(source.slot, slot);
        debug_assert!(
            source.instance.is_none(),
            "ready commit entries must be unique"
        );
        source.instance = Some(id.serial());
        self.ready_to_commit.push((slot, entry));
    }

    pub(crate) fn mark_module_ready(&mut self, slot: ModuleSlot) {
        let module = self
            .resolve
            .modules
            .remove(&slot)
            .expect("missing pending module handle while preparing lifecycle");
        self.stage_ready(slot, module);
    }

    pub(crate) fn build_lifecycle_order(&self, root: ModuleSlot, order: &mut Vec<ModuleSlot>) {
        order.clear();
        let pending_len = self.resolve.dynamics.len() + self.resolve.modules.len();
        if pending_len == 1 {
            order.push(root);
            return;
        }
        order.reserve(pending_len);

        let mut visited = EntitySet::default();
        let mut stack = Vec::with_capacity(pending_len.saturating_mul(2));
        stack.push((root, false));

        while let Some((id, expanded)) = stack.pop() {
            if expanded {
                order.push(id);
                continue;
            }
            if !visited.insert(id) {
                continue;
            }
            let Some(direct_deps) = self.resolve.direct_deps(id) else {
                continue;
            };

            stack.push((id, true));
            for &dep in direct_deps.iter().rev() {
                stack.push((dep, false));
            }
        }
    }

    pub(crate) fn into_publish(self) -> PublishSession<Arch> {
        let Self {
            resolve,
            ready_to_commit,
            lazy_scope,
        } = self;
        let ResolveSession {
            dynamics,
            modules,
            guards,
            bindings,
            sources,
            pins,
        } = resolve;
        assert!(
            dynamics.is_empty() && modules.is_empty(),
            "all pending modules must be relocated before publication"
        );
        PublishSession {
            guards,
            modules: ready_to_commit,
            lazy_scope,
            bindings,
            pending_sources: sources,
            pins,
        }
    }
}

impl<Arch> PublishSession<Arch>
where
    Arch: RelocationArch,
{
    pub(crate) fn initializers(&self) -> Box<[ModuleHandle<Arch>]> {
        self.modules
            .iter()
            .map(|(_, entry)| entry.module.clone())
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    pub(crate) fn commit_into<Meta>(
        self,
        committed: &mut CommittedStorage<Meta, Arch>,
        root: ModuleSlot,
    ) -> Result<CommitResult>
    where
        Meta: Default,
    {
        let Self {
            guards,
            modules,
            bindings,
            mut lazy_scope,
            mut pending_sources,
            mut pins,
        } = self;
        for id in guards {
            if !committed.contains_id(id)? {
                return Err(LinkerError::context(LinkContextError::ModuleChanged { id }).into());
            }
        }
        for &source in pending_sources.entries.keys() {
            if committed.module_for_source(source).is_some() {
                return Err(
                    LinkerError::context(LinkContextError::SourceOccupied { source }).into(),
                );
            }
        }
        // Relocation records exact provider instances. Verify those providers
        // still exist, not merely another load of the same source.
        for (slot, entry) in &modules {
            let module = &entry.module;
            debug_assert_eq!(
                pending_sources
                    .entries
                    .get(&module.source_id())
                    .map(|source| source.slot),
                Some(*slot)
            );
            let find_provider = |provider: ModuleInstanceId| {
                pending_sources
                    .entries
                    .get(&provider.source_id())
                    .filter(|source| source.instance == Some(provider.serial()))
                    .map(|source| source.slot)
                    .or_else(|| committed.module_for_binding(provider))
            };
            let missing_provider = module.state().with_effects(|bindings, requested_pins| {
                let providers = bindings
                    .iter()
                    .map(|id| (*id, false))
                    .chain(requested_pins.iter().map(|id| (*id, true)));
                for (provider, pin) in providers {
                    let Some(slot) = find_provider(provider) else {
                        return Some(provider);
                    };
                    if pin && !pins.contains(&slot) {
                        pins.push(slot);
                    }
                }
                None
            });
            if let Some(id) = missing_provider {
                return Err(
                    LinkerError::context(LinkContextError::DependencyMissing { id }).into(),
                );
            }
        }
        let committed_ids = committed.publish(modules.len(), |publication| {
            let mut committed_ids = Vec::with_capacity(modules.len());
            for (slot, entry) in modules {
                let StagedModule {
                    entry_key,
                    module,
                    managed,
                    direct_deps,
                    lazy,
                } = entry;
                // An explicit root can use its caller's search paths during resolution.
                // Only dependencies retain their introducing module after publication.
                let loader = if slot == root {
                    None
                } else {
                    pending_sources.entries[&module.source_id()].loader
                };
                let mut stored = StoredEntry::new(
                    entry_key,
                    module,
                    managed,
                    loader,
                    direct_deps,
                    (lazy && slot != root).then_some(root),
                    Meta::default(),
                );
                // The root owns the snapshot even if only a dependency uses lazy binding.
                if slot == root {
                    stored.load_group = lazy_scope.take();
                }
                committed_ids.push(publication.insert(slot, stored));
            }
            for (key, modules) in bindings {
                for module in modules {
                    publication.bind_key(key.clone(), module);
                }
            }
            for &slot in &pins {
                publication.pin(slot);
            }
            committed_ids
        });
        pending_sources.disarm();
        Ok(CommitResult {
            modules: committed_ids.into_boxed_slice(),
            pins: pins.into_boxed_slice(),
        })
    }
}
