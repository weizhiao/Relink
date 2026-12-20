use super::ExternalModule;
use super::storage::{
    CommittedStorage, ModuleId, ModuleKey, ModuleSlot, ReservationReturns, StoredEntry,
};
use crate::{
    LinkContextError, LinkerError, Result,
    entity::EntitySet,
    image::{Module, ModuleHandle, ModuleInstanceId, ModuleScope, RawDynamic},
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

pub(super) struct PendingDynamic<P> {
    pub(super) entry_key: ModuleKey,
    pub(super) raw: P,
    pub(super) direct_deps: Option<Box<[ModuleSlot]>>,
}

pub(super) struct StagedModule<Arch: RelocationArch> {
    pub(super) entry_key: ModuleKey,
    pub(super) module: ModuleHandle<Arch>,
    pub(super) managed: bool,
    pub(super) direct_deps: Box<[ModuleSlot]>,
    pub(super) lazy: bool,
}

struct StagedSource {
    slot: ModuleSlot,
    loader: Option<ModuleSlot>,
    instance: NonZeroUsize,
}

pub(super) struct PendingSources {
    entries: BTreeMap<ModuleSourceId, StagedSource>,
    returns: ReservationReturns,
}

impl PendingSources {
    pub(super) fn new(returns: ReservationReturns) -> Self {
        Self {
            entries: BTreeMap::new(),
            returns,
        }
    }

    pub(super) fn reserve<Meta, Arch: RelocationArch>(
        &mut self,
        committed: &mut CommittedStorage<Meta, Arch>,
        id: ModuleInstanceId,
        loader: Option<ModuleSlot>,
    ) -> ModuleSlot {
        if self.entries.is_empty() {
            committed.reclaim_returned_slots();
        }
        let Entry::Vacant(entry) = self.entries.entry(id.source_id()) else {
            panic!("pending module sources must be unique");
        };
        let slot = committed.alloc_module();
        entry.insert(StagedSource {
            slot,
            loader,
            instance: id.serial(),
        });
        slot
    }

    pub(super) fn contains(&self, source: ModuleSourceId) -> bool {
        self.entries.contains_key(&source)
    }

    pub(super) fn resolve<Meta, Arch: RelocationArch>(
        &self,
        committed: &CommittedStorage<Meta, Arch>,
        id: ModuleInstanceId,
    ) -> Result<ModuleSlot> {
        self.entries
            .get(&id.source_id())
            .filter(|source| source.instance == id.serial())
            .map(|source| source.slot)
            .or_else(|| committed.module_for_binding(id))
            .ok_or_else(|| LinkerError::context(LinkContextError::DependencyMissing { id }).into())
    }

    pub(super) fn validate_bindings<Meta, Arch: RelocationArch>(
        &self,
        committed: &CommittedStorage<Meta, Arch>,
        module: &ModuleHandle<Arch>,
        pins: &mut Vec<ModuleSlot>,
    ) -> Result<()> {
        module.state().with_effects(|bindings, requested| {
            for &id in bindings {
                self.resolve(committed, id)?;
            }
            for &id in requested {
                let slot = self.resolve(committed, id)?;
                if !pins.contains(&slot) {
                    pins.push(slot);
                }
            }
            Ok(())
        })
    }

    pub(super) fn disarm(&mut self) {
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
    pub(super) dynamics: BTreeMap<ModuleSlot, PendingDynamic<RawDynamic<D, Arch, R, Tls>>>,
    pub(super) modules: BTreeMap<ModuleSlot, StagedModule<Arch>>,
    // Only modules already committed at resolution can change before publication.
    guards: Vec<ModuleId>,
    bindings: BTreeMap<ModuleKey, Vec<ModuleSlot>>,
    pub(super) sources: PendingSources,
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
            sources: PendingSources::new(returns),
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
    pub(crate) fn pin(&mut self, slot: ModuleSlot) {
        if !self.pins.contains(&slot) {
            self.pins.push(slot);
        }
    }

    #[inline]
    pub(crate) fn direct_deps(&self, slot: ModuleSlot) -> Option<&[ModuleSlot]> {
        self.dynamics
            .get(&slot)
            .and_then(|entry| entry.direct_deps.as_deref())
            .or_else(|| {
                self.modules
                    .get(&slot)
                    .map(|entry| entry.direct_deps.as_ref())
            })
    }

    #[inline]
    pub(crate) fn dynamic_payload(&self, slot: ModuleSlot) -> Option<&RawDynamic<D, Arch, R, Tls>> {
        self.dynamics.get(&slot).map(|entry| &entry.raw)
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
            .direct_deps = Some(direct_deps.into_boxed_slice());
    }

    pub(crate) fn set_module_deps(&mut self, slot: ModuleSlot, direct_deps: Box<[ModuleSlot]>) {
        self.modules
            .get_mut(&slot)
            .expect("session entry must exist for a staged module")
            .direct_deps = direct_deps;
    }

    #[inline]
    pub(crate) fn track_committed(&mut self, id: ModuleId) {
        self.guards.push(id);
    }

    pub(crate) fn build_lifecycle_order(&self, root: ModuleSlot, order: &mut Vec<ModuleSlot>) {
        order.clear();
        let pending_len = self.dynamics.len() + self.modules.len();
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
            let Some(direct_deps) = self.direct_deps(id) else {
                continue;
            };

            stack.push((id, true));
            for &dep in direct_deps.iter().rev() {
                stack.push((dep, false));
            }
        }
    }

    pub(super) fn into_publish(
        self,
        modules: Vec<(ModuleSlot, StagedModule<Arch>)>,
        lazy_scope: Option<ModuleScope<Arch>>,
    ) -> PublishSession<Arch> {
        assert!(
            self.dynamics.is_empty() && self.modules.is_empty(),
            "all pending modules must be relocated before publication"
        );
        PublishSession {
            guards: self.guards,
            modules,
            lazy_scope,
            bindings: self.bindings,
            pending_sources: self.sources,
            pins: self.pins,
        }
    }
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

impl<Arch> PublishSession<Arch>
where
    Arch: RelocationArch,
{
    pub(crate) fn initializers(&self) -> Box<[ModuleHandle<Arch>]> {
        self.modules
            .iter()
            .filter(|(_, entry)| entry.managed)
            .map(|(_, entry)| entry.module.clone())
            .collect()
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
            if !entry.managed {
                ExternalModule::ensure_initialized(module)?;
            }
            debug_assert_eq!(
                pending_sources
                    .entries
                    .get(&module.source_id())
                    .map(|source| source.slot),
                Some(*slot)
            );
            pending_sources.validate_bindings(committed, module, &mut pins)?;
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
