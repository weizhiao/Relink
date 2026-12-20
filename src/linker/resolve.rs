use super::{
    ExternalModule,
    resolver::{
        KeyResolver, LoaderVisitor, ResolveRequest, ResolvedDependency, ResolvedKey, ResolvedKind,
    },
    session::{PendingDynamic, ResolveSession, StagedModule},
    storage::{CommittedStorage, EntryModule, LoadGroup, ModuleKey, ModuleSlot},
};
use crate::{
    Result,
    entity::push_unique,
    image::{Module, ModuleInstanceId, ModuleScope, ModuleSearch, PathTokens, RawDynamic},
    input::ModuleSourceId,
    loader::LoaderRun,
    memory::RegionAccess,
    observer::LoadObserver,
    os::Mmap,
    relocation::RelocationArch,
    tls::TlsResolver,
};
use alloc::vec::Vec;

pub(super) struct ResolveContext<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
    Meta,
> {
    committed: &'a mut CommittedStorage<Meta, Arch>,
    session: &'a mut ResolveSession<D, Arch, R, Tls>,
    tokens: PathTokens,
}

impl<'a, D, Arch, R, Tls, Meta> ResolveContext<'a, D, Arch, R, Tls, Meta>
where
    D: Default + Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    #[inline]
    pub(super) fn new(
        committed: &'a mut CommittedStorage<Meta, Arch>,
        session: &'a mut ResolveSession<D, Arch, R, Tls>,
        tokens: PathTokens,
    ) -> Self {
        Self {
            committed,
            session,
            tokens,
        }
    }

    fn known_module(&self, key: &[u8]) -> Option<ModuleSlot> {
        self.committed
            .module_for_key(key)
            .or_else(|| self.session.module_for_key(key))
    }

    fn module_for_source(&self, id: ModuleSourceId) -> Option<ModuleSlot> {
        self.committed
            .module_for_source(id)
            .or_else(|| self.session.module_for_source(id))
    }

    fn reserve_named(
        &mut self,
        id: ModuleInstanceId,
        loader: Option<ModuleSlot>,
        key: &ModuleKey,
        search: &ModuleSearch,
    ) -> ModuleSlot {
        let slot = self.session.sources.reserve(self.committed, id, loader);
        self.session.bind_key(key.clone(), slot);
        let path = search.path().as_bytes();
        if !path.is_empty() && path != key.as_bytes() {
            self.session.bind_key(path.into(), slot);
        }
        if let Some(soname) = search.soname()
            && soname != key.as_bytes()
            && (path.is_empty() || soname != path)
        {
            self.session.bind_key(soname.into(), slot);
        }
        slot
    }

    pub(super) fn stage_mapped(
        &mut self,
        key: ModuleKey,
        raw: RawDynamic<D, Arch, R, Tls>,
        caller: Option<ModuleSlot>,
    ) -> ModuleSlot {
        if let Some(slot) = self
            .committed
            .module_for_source(raw.state().instance_id().source_id())
        {
            self.session.bind_key(key, slot);
            return slot;
        }
        self.stage_dynamic(key, raw, caller)
    }

    fn stage_dynamic(
        &mut self,
        entry_key: ModuleKey,
        payload: RawDynamic<D, Arch, R, Tls>,
        loader: Option<ModuleSlot>,
    ) -> ModuleSlot {
        let slot = self.reserve_named(
            payload.state().instance_id(),
            loader,
            &entry_key,
            &payload.search,
        );
        self.session.dynamics.insert(
            slot,
            PendingDynamic {
                entry_key,
                raw: payload,
                direct_deps: Default::default(),
            },
        );
        slot
    }

    fn stage_module(
        &mut self,
        entry_key: ModuleKey,
        module: ExternalModule<Arch>,
        parent: Option<ModuleSlot>,
    ) -> ModuleSlot {
        let slot = self.reserve_named(
            module.state().instance_id(),
            parent,
            &entry_key,
            module.search(),
        );
        self.session.modules.insert(
            slot,
            StagedModule {
                entry_key,
                module: EntryModule::External(module),
                lazy: false,
                direct_deps: Default::default(),
            },
        );
        slot
    }

    pub(super) fn stage<Obs, M>(
        &mut self,
        entry_key: ModuleKey,
        resolved: ResolvedKey<'_, Arch>,
        parent: Option<ModuleSlot>,
        loader: &mut LoaderRun<'_, Obs, D, Tls, Arch, M>,
    ) -> Result<ModuleSlot>
    where
        Obs: LoadObserver<D, Arch>,
        M: Mmap<Region = R>,
    {
        let (resolved, pinned, aliases) = resolved.into_parts();
        let mut module_deps = None;
        let slot = if let Some(slot) = self.known_module(&entry_key) {
            slot
        } else {
            if let ResolvedKind::Module { module, .. } = &resolved {
                self.committed.ensure_domain(module.domain_id())?;
            }
            if let Some(slot) = self.module_for_source(resolved.source_id()) {
                self.session.bind_key(entry_key, slot);
                slot
            } else {
                match resolved {
                    ResolvedKind::Load { reader, ehdr } => {
                        let raw = loader.load_dynamic_with_ehdr(reader, ehdr)?;
                        self.stage_dynamic(entry_key, raw, parent)
                    }
                    ResolvedKind::Module { module, deps } => {
                        ExternalModule::ensure_initialized(&module)?;
                        module_deps = Some(deps);
                        self.stage_module(entry_key, module, parent)
                    }
                }
            }
        };
        // Publish names into the pending graph before descending into supplied
        // dependencies, so aliases and cycles resolve to this same instance.
        for alias in aliases {
            self.session.bind_key(alias, slot);
        }
        if let Some(deps) = module_deps {
            let mut direct_deps = Vec::with_capacity(deps.len());
            for ResolvedDependency { key, resolved } in deps {
                let dep = self.stage(key, resolved, Some(slot), loader)?;
                push_unique(&mut direct_deps, dep);
            }
            self.session
                .set_module_deps(slot, direct_deps.into_boxed_slice());
        }
        if pinned {
            self.session.pin(slot);
        }
        Ok(slot)
    }

    fn source(&self, slot: ModuleSlot) -> &RawDynamic<D, Arch, R, Tls> {
        self.session
            .dynamic_payload(slot)
            .expect("dependency source must be present for a staged dynamic module")
    }

    fn visit_loaders(&self, mut slot: ModuleSlot, visitor: &mut LoaderVisitor<'_>) -> Result<()> {
        loop {
            let Some((search, loader)) = self.session.loader_search(slot) else {
                return self.committed.visit_loaders(Some(slot), visitor);
            };
            if !visitor(search)? {
                return Ok(());
            }
            let Some(loader) = loader else {
                return Ok(());
            };
            slot = loader;
        }
    }

    fn resolve_dynamic_deps<Obs, M, Resolver>(
        &mut self,
        slot: ModuleSlot,
        loader: &mut LoaderRun<'_, Obs, D, Tls, Arch, M>,
        resolver: &Resolver,
    ) -> Result<Vec<ModuleSlot>>
    where
        Resolver: KeyResolver<Arch>,
        Obs: LoadObserver<D, Arch>,
        M: Mmap<Region = R>,
    {
        let needed_len = self.source(slot).needed_libs().len();
        let mut direct_deps = Vec::with_capacity(needed_len);
        for idx in 0..needed_len {
            let source = self.source(slot);
            let needed = source.needed_libs()[idx];
            let dep = if let Some(dep) = self.known_module(needed) {
                dep
            } else {
                let loaders = |visitor: &mut LoaderVisitor<'_>| self.visit_loaders(slot, visitor);
                let req =
                    ResolveRequest::dependency(needed, &source.search, &self.tokens, &loaders);
                let resolved = resolver.resolve(req)?;
                self.stage(needed.into(), resolved, Some(slot), loader)?
            };
            push_unique(&mut direct_deps, dep);
        }
        Ok(direct_deps)
    }

    pub(super) fn resolve_graph<Obs, M, Resolver>(
        &mut self,
        root: ModuleSlot,
        loader: &mut LoaderRun<'_, Obs, D, Tls, Arch, M>,
        resolver: &Resolver,
    ) -> Result<Option<ModuleScope<Arch>>>
    where
        Resolver: KeyResolver<Arch>,
        Obs: LoadObserver<D, Arch>,
        M: Mmap<Region = R>,
    {
        if self.committed.contains_module(root) {
            self.session
                .track_committed(self.committed.make_module_id(root));
            return Ok(None);
        }

        let mut group = LoadGroup::new(root);
        let mut members = Vec::new();
        // Each slot is visited once, so cycles never repeat dependency resolution.
        while let Some(slot) = group.next() {
            if let Some(entry) = self.committed.module(slot) {
                self.session
                    .track_committed(self.committed.make_module_id(slot));
                group.extend(entry.direct_deps());
                members.push(entry.module.handle());
                continue;
            }
            if let Some(entry) = self.session.modules.get(&slot) {
                group.extend(&entry.direct_deps);
                members.push(entry.module.handle());
                continue;
            }
            let deps = self.resolve_dynamic_deps(slot, loader, resolver)?;
            let entry = self
                .session
                .dynamics
                .get_mut(&slot)
                .expect("missing dynamic image");
            entry.direct_deps = deps.into_boxed_slice();
            group.extend(&entry.direct_deps);
            members.push(entry.raw.module_handle());
        }
        Ok(Some(ModuleScope::from_admitted(
            self.committed.domain(),
            members,
        )))
    }
}

impl<Meta, Arch: RelocationArch> CommittedStorage<Meta, Arch> {
    fn visit_loaders(
        &self,
        mut slot: Option<ModuleSlot>,
        visitor: &mut LoaderVisitor<'_>,
    ) -> Result<()> {
        while let Some(entry) = slot.and_then(|slot| self.module(slot)) {
            if !visitor(entry.module.search())? {
                break;
            }
            slot = entry.loader();
        }
        Ok(())
    }

    pub(super) fn resolve_root<'cfg, Resolver: KeyResolver<Arch>>(
        &self,
        root: Resolver::Root,
        caller: Option<ModuleSlot>,
        tokens: &PathTokens,
        resolver: &'cfg Resolver,
    ) -> Result<ResolvedKey<'cfg, Arch>> {
        let search = caller
            .and_then(|slot| self.module(slot))
            .map(|entry| entry.module.search())
            .unwrap_or_else(|| ModuleSearch::empty());
        let loaders = |visitor: &mut LoaderVisitor<'_>| self.visit_loaders(caller, visitor);
        resolver.resolve(ResolveRequest::root(root, search, tokens, &loaders))
    }
}
