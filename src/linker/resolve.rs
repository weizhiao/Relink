use super::{
    ExternalModule,
    resolver::{
        KeyResolver, LoaderVisitor, ResolveRequest, ResolvedDependency, ResolvedKey, ResolvedKind,
    },
    session::{PendingDynamic, ResolveSession, StagedModule},
    storage::{CommittedStorage, LoadGroup, ModuleKey, ModuleSlot},
};
use crate::{
    Result,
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

#[inline]
fn push_dep(deps: &mut Vec<ModuleSlot>, dep: ModuleSlot) {
    if !deps.contains(&dep) {
        deps.push(dep);
    }
}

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
                direct_deps: None,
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
                module: module.into(),
                managed: false,
                lazy: false,
                direct_deps: Default::default(),
            },
        );
        slot
    }

    fn stage<Obs, M>(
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
            match resolved {
                ResolvedKind::Load { reader, ehdr } => {
                    if let Some(slot) = self.module_for_source(reader.source_id()) {
                        self.session.bind_key(entry_key, slot);
                        slot
                    } else {
                        let payload = loader.load_dynamic_with_ehdr(reader, ehdr)?;
                        self.stage_dynamic(entry_key, payload, parent)
                    }
                }
                ResolvedKind::Module { module, deps } => {
                    self.committed.ensure_domain(module.domain_id())?;
                    if let Some(slot) = self.module_for_source(module.source_id()) {
                        self.session.bind_key(entry_key, slot);
                        slot
                    } else {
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
                push_dep(&mut direct_deps, dep);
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

    fn search(&self, slot: ModuleSlot) -> Option<&ModuleSearch> {
        if let Some(raw) = self.session.dynamic_payload(slot) {
            return Some(&raw.search);
        }
        self.session
            .staged_module(slot)
            .or_else(|| self.committed.module(slot).map(|module| module.handle()))
            .map(|module| module.search())
    }

    fn visit_loaders(&self, mut slot: ModuleSlot, visitor: &mut LoaderVisitor<'_>) -> Result<()> {
        loop {
            if let Some(search) = self.search(slot)
                && !visitor(search)?
            {
                return Ok(());
            }
            let Some(loader) = self
                .session
                .loader(slot)
                .or_else(|| self.committed.module(slot)?.loader())
            else {
                return Ok(());
            };
            slot = loader;
        }
    }

    fn resolve_root_input<'cfg, Resolver>(
        &self,
        root: Resolver::Root,
        caller: Option<ModuleSlot>,
        resolver: &'cfg Resolver,
    ) -> Result<ResolvedKey<'cfg, Arch>>
    where
        Resolver: KeyResolver<Arch>,
    {
        let search = caller
            .and_then(|slot| self.search(slot))
            .unwrap_or_else(|| ModuleSearch::empty());
        let loaders = |visitor: &mut LoaderVisitor<'_>| match caller {
            Some(slot) => self.visit_loaders(slot, visitor),
            None => Ok(()),
        };
        let req = ResolveRequest::root(root, search, &self.tokens, &loaders);
        resolver.resolve(req)
    }

    pub(super) fn resolve_committed_root<Resolver>(
        &self,
        root: Resolver::Root,
        caller: Option<ModuleSlot>,
        resolver: &Resolver,
    ) -> Result<Option<ModuleSlot>>
    where
        Resolver: KeyResolver<Arch>,
    {
        let resolved = self.resolve_root_input(root, caller, resolver)?;
        let (resolved, _, _) = resolved.into_parts();
        let source = match resolved {
            ResolvedKind::Load { reader, .. } => reader.source_id(),
            ResolvedKind::Module { module, .. } => module.source_id(),
        };
        Ok(self.module_for_source(source))
    }

    fn pending_deps_for<Obs, M, Resolver>(
        &mut self,
        slot: ModuleSlot,
        loader: &mut LoaderRun<'_, Obs, D, Tls, Arch, M>,
        resolver: &Resolver,
    ) -> Result<&[ModuleSlot]>
    where
        Resolver: KeyResolver<Arch>,
        Obs: LoadObserver<D, Arch>,
        M: Mmap<Region = R>,
    {
        if self.session.direct_deps(slot).is_none() {
            let needed_len = self.source(slot).needed_libs().len();
            let mut direct_deps = Vec::with_capacity(needed_len);
            for idx in 0..needed_len {
                let (request_key, resolved) = {
                    let source = self.source(slot);
                    let search = &source.search;
                    let needed = source.needed_libs()[idx];
                    if let Some(dep) = self.known_module(needed) {
                        push_dep(&mut direct_deps, dep);
                        continue;
                    }
                    let loaders =
                        |visitor: &mut LoaderVisitor<'_>| self.visit_loaders(slot, visitor);
                    let req = ResolveRequest::dependency(needed, search, &self.tokens, &loaders);
                    let resolved = resolver.resolve(req)?;
                    (ModuleKey::from(needed), resolved)
                };
                let dep = self.stage(request_key, resolved, Some(slot), loader)?;
                push_dep(&mut direct_deps, dep);
            }
            self.session.set_direct_deps(slot, direct_deps);
        }
        Ok(self
            .session
            .direct_deps(slot)
            .expect("resolved module must retain its direct dependencies"))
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
        while let Some(slot) = group.next() {
            if let Some(entry) = self.committed.module(slot) {
                // LoadGroup visits each slot once, so each committed id needs one check.
                self.session
                    .track_committed(self.committed.make_module_id(slot));
                group.extend(entry.direct_deps());
                members.push(entry.handle().clone());
                continue;
            }
            group.extend(self.pending_deps_for(slot, loader, resolver)?);
            let module = if let Some(raw) = self.session.dynamic_payload(slot) {
                raw.module_handle()
            } else {
                self.session
                    .staged_module(slot)
                    .expect("resolved module must have a handle")
                    .clone()
            };
            members.push(module);
        }
        Ok(Some(ModuleScope::from_admitted(
            self.committed.domain(),
            members,
        )))
    }

    pub(super) fn resolve_root<Obs, M, Resolver>(
        &mut self,
        root: Resolver::Root,
        request_key: ModuleKey,
        caller: Option<ModuleSlot>,
        loader: &mut LoaderRun<'_, Obs, D, Tls, Arch, M>,
        resolver: &Resolver,
    ) -> Result<ModuleSlot>
    where
        Resolver: KeyResolver<Arch>,
        Obs: LoadObserver<D, Arch>,
        M: Mmap<Region = R>,
    {
        let resolved = self.resolve_root_input(root, caller, resolver)?;
        self.stage(request_key, resolved, caller, loader)
    }
}
