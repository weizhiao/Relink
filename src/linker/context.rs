use super::storage::{
    CommittedStorage, ContextId, LeaseError, LoadGroup, ModuleId, ModuleKey, ModuleLease,
    ModuleSlot, StoredEntry,
};
use super::unload::PendingUnload;
use crate::{
    Result,
    arch::NativeArch,
    entity::EntitySet,
    image::{GlobalScope, Module, ModuleScope, SearchPathPool, Symbol},
    linker::{AddressIndex, AddressMatch},
    memory::VmAddr,
    relocation::{RelocationArch, SymbolRegistry},
    runtime::{AddressSpaceId, Domain},
    sync::Arc,
    tls::TlsResolver,
};
use alloc::vec::Vec;

/// A symbol namespace containing loaded modules and their dependencies.
///
/// Used with [`crate::Linker`]. All modules must match the context's fixed domain.
/// Contexts can share a domain while keeping independent module IDs, dependency
/// graphs, and GNU unique symbol definitions.
///
/// Each context owns the ELF images it loads through [`crate::Linker`].
/// Load a fresh image in each context or register an [`ExternalModule`](super::ExternalModule)
/// with [`Self::insert`]. Each entry has its own `Meta`.
pub struct LinkContext<Meta = (), Arch: RelocationArch = NativeArch, Tls: TlsResolver<Arch> = ()> {
    pub(super) domain: Domain<Arch, Tls>,
    // Finalizers may still need the global namespace during context teardown.
    pub(super) committed: CommittedStorage<Meta, Arch>,
    pub(super) global: GlobalScope<Arch>,
    pub(super) symbols: Arc<SymbolRegistry<Arch>>,
    pub(crate) search_paths: SearchPathPool,
}

impl LinkContext<(), NativeArch, ()> {
    /// Creates an empty namespace for the current native process with TLS disabled.
    ///
    /// Use [`new`](Self::new) when the namespace needs custom metadata, an
    /// explicit target architecture or TLS resolver, or another runtime domain.
    #[inline]
    pub fn for_process() -> Self {
        Self::new(Domain::native(AddressSpaceId::PROCESS))
    }
}

impl<Meta, Arch, Tls> LinkContext<Meta, Arch, Tls>
where
    Arch: RelocationArch,
    Tls: TlsResolver<Arch>,
{
    /// Creates an empty link context bound to a fixed runtime domain.
    pub fn new(domain: Domain<Arch, Tls>) -> Self {
        Self {
            global: GlobalScope::new(domain.id()),
            committed: CommittedStorage::new(ContextId::fresh(), domain.id()),
            domain,
            symbols: Arc::new(SymbolRegistry::new()),
            search_paths: SearchPathPool::default(),
        }
    }

    /// Returns the fixed domain used by this context and all its loader runs.
    pub fn domain(&self) -> &Domain<Arch, Tls> {
        &self.domain
    }

    /// Returns this context's symbol-namespace identity.
    #[inline]
    pub fn context_id(&self) -> ContextId {
        self.committed.context()
    }

    /// Returns this namespace's live global symbol scope.
    ///
    /// The scope is updated by [`promote_global`](Self::promote_global),
    /// [`extend_global`](Self::extend_global), and unloading. It can be supplied
    /// to a standalone [`Relocator`](crate::Relocator) run when that relocation
    /// should share this context's global namespace.
    #[inline]
    pub const fn global_scope(&self) -> &GlobalScope<Arch> {
        &self.global
    }

    /// Returns the shared dynamic search-path pool for target token configuration.
    ///
    /// Configure `$LIB` and `$PLATFORM` before loading modules so their
    /// `DT_RPATH` and `DT_RUNPATH` entries can be expanded once while loading.
    #[inline]
    pub fn search_paths_mut(&mut self) -> &mut SearchPathPool {
        &mut self.search_paths
    }

    /// Returns this context's directory pool and dynamic path-token settings.
    #[inline]
    pub fn search_paths(&self) -> &SearchPathPool {
        &self.search_paths
    }

    /// Returns whether no modules have been committed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.committed.is_empty()
    }

    /// Returns whether `id` refers to a committed module in this context.
    /// Stale IDs and IDs from other contexts return `false`.
    #[inline]
    pub fn contains_module(&self, id: ModuleId) -> bool {
        self.committed.contains_id(id)
    }

    /// Returns the committed module id associated with `key`.
    #[inline]
    pub fn module_id(&self, key: impl AsRef<[u8]>) -> Option<ModuleId> {
        self.committed
            .module_for_key(key)
            .map(|slot| self.committed.make_module_id(slot))
    }

    /// Returns the committed module id for this exact loaded module instance.
    ///
    /// A different instance loaded from the same source does not match.
    #[inline]
    pub fn module_id_for(&self, module: &dyn Module<Arch>) -> Option<ModuleId> {
        self.committed
            .module_for_binding(module.state().instance_id())
            .map(|slot| self.committed.make_module_id(slot))
    }

    /// Finds the committed mapping containing `addr`.
    pub fn address_at(&self, addr: VmAddr) -> Option<AddressMatch> {
        self.committed.addresses.find(addr)
    }

    /// Retains a read-only address index for the current committed modules.
    ///
    /// Later commits and removals use copy-on-write. This snapshot does not keep
    /// modules or mappings alive: the caller must retain their owners while
    /// querying it.
    pub fn address_index(&self) -> Arc<AddressIndex> {
        self.committed.addresses.clone()
    }

    /// Validates `id` and borrows its module, metadata and dependencies.
    ///
    /// The view dereferences to [`Module`]. Use [`ModuleRef::as_module`] to
    /// pass the module to a function accepting `&dyn Module`.
    #[inline]
    pub fn module(&self, id: ModuleId) -> Result<ModuleRef<'_, Meta, Arch>> {
        Ok(ModuleRef {
            storage: &self.committed,
            entry: self.committed.checked_module(id)?,
        })
    }

    /// Returns mutable metadata owned by this context entry.
    #[inline]
    pub fn meta_mut(&mut self, id: ModuleId) -> Result<&mut Meta> {
        let slot = self.committed.module_slot(id)?;
        Ok(self
            .committed
            .module_mut(slot)
            .expect("validated module id must refer to committed state")
            .meta_mut())
    }

    /// Iterates committed modules in publication order. The linker publishes
    /// dependencies before their dependents except in cycles.
    #[inline]
    pub fn load_order(&self) -> impl Iterator<Item = ModuleId> + '_ {
        self.committed
            .lifecycle()
            .map(|slot| self.committed.make_module_id(slot))
    }

    /// Registers an alternate key for an already committed module.
    ///
    /// Candidates retain registration order. If the current target is
    /// unloaded, lookup falls back to the next registered module.
    pub fn add_alias(&mut self, module_id: ModuleId, alias: impl Into<ModuleKey>) -> Result<()> {
        let module_slot = self.committed.module_slot(module_id)?;
        self.committed.bind_key(alias.into(), module_slot);
        Ok(())
    }

    /// Adds one direct acquisition of a committed module.
    ///
    /// Acquisitions are roots for dependency reachability. Dependency edges do
    /// not acquire their targets.
    pub fn acquire(&mut self, id: ModuleId) -> Result<ModuleLease> {
        let slot = self.committed.module_slot(id)?;
        self.committed
            .module_mut(slot)
            .expect("validated module id must refer to committed state")
            .acquire_root();
        Ok(ModuleLease::new(id))
    }

    fn lease_slot(&self, lease: ModuleLease) -> core::result::Result<ModuleSlot, LeaseError> {
        self.committed
            .module_slot(lease.id())
            .map_err(|error| LeaseError {
                error,
                acquisition: lease,
            })
    }

    /// Converts one direct acquisition into a permanent context root.
    ///
    /// A pinned module and its dependency closure remain committed until the
    /// context itself is dropped. Pinning an already pinned module is
    /// idempotent, but still consumes the supplied acquisition.
    /// A rejected lease is returned in [`LeaseError::acquisition`].
    pub fn pin(&mut self, lease: ModuleLease) -> core::result::Result<(), LeaseError> {
        let slot = self.lease_slot(lease)?;
        let module = self
            .committed
            .module_mut(slot)
            .expect("validated module id must refer to committed state");
        module.release_root();
        module.pin();
        Ok(())
    }

    /// Promotes the root and its transitive dependencies to global visibility
    /// in breadth-first order. Already visible modules keep their positions.
    ///
    /// Promotion changes visibility only. Existing leases and dependency
    /// reachability continue to control module lifetime.
    pub fn promote_global(&mut self, root: ModuleId) -> Result<()> {
        let root = self.committed.module_slot(root)?;
        let mut group = LoadGroup::new(root);
        let mut global = self.global.write();
        while let Some(slot) = group.next() {
            group.extend(self.committed.promote_global(slot, &mut global));
        }
        Ok(())
    }

    /// Appends modules to global lookup order without traversing their dependencies.
    /// Leases, pins, and dependency reachability still control module lifetime.
    pub fn extend_global(&mut self, modules: &[ModuleId]) -> Result<()> {
        self.committed
            .extend_global(modules, &mut self.global.write())
    }

    /// Releases one acquisition and runs finalizers for unreachable
    /// linker-loaded modules before returning.
    /// A rejected acquisition is returned intact in [`LeaseError::acquisition`].
    ///
    /// A reachable lazy dependency retains its original load group even after
    /// all jump slots have been resolved. External modules keep their own lifecycle.
    ///
    /// Finalizers can call back into the host. If they need a lock held by the
    /// caller, use [`Self::release_deferred`] to run them outside that lock.
    pub fn release(&mut self, lease: ModuleLease) -> core::result::Result<(), LeaseError> {
        self.detach(lease, &[]).map(drop)
    }

    /// Releases one acquisition and removes unreachable modules from lookup
    /// immediately. Drop the returned batch after releasing external locks
    /// to run the finalizers.
    ///
    /// Keep at most one batch pending when possible. Local variables drop in
    /// reverse declaration order, which can reverse the order of two batches.
    ///
    /// # Safety
    /// Keep the context alive and the batch's dependencies initialized until
    /// all finalizers finish. Complete batches from this context in release
    /// order, including during unwinding. Prevent concurrent or reentrant
    /// calls to release or rollback from finalizing dependencies prematurely.
    pub unsafe fn release_deferred(
        &mut self,
        lease: ModuleLease,
    ) -> core::result::Result<PendingUnload<Meta, Arch>, LeaseError> {
        self.detach(lease, &[])
    }

    pub(super) fn detach(
        &mut self,
        lease: ModuleLease,
        pins: &[ModuleSlot],
    ) -> core::result::Result<PendingUnload<Meta, Arch>, LeaseError> {
        let slot = self.lease_slot(lease)?;
        for &pin in pins {
            self.committed
                .module_mut(pin)
                .expect("published pin must remain committed until rollback")
                .unpin();
        }
        let refs = self
            .committed
            .module_mut(slot)
            .expect("validated module id must refer to committed state")
            .release_root();
        if refs != 0 {
            return Ok(PendingUnload(Vec::new()));
        }

        let mut global = self.global.write();
        for provider in self.symbols.take_pending_pins() {
            if let Some(slot) = self.committed.module_for_binding(provider) {
                self.committed
                    .module_mut(slot)
                    .expect("lazy pin provider must remain committed")
                    .pin();
            }
        }
        let mut reachable = EntitySet::default();
        let mut pending = self
            .committed
            .lifecycle()
            .filter(|slot| {
                self.committed
                    .module(*slot)
                    .is_some_and(|module| module.is_root())
            })
            .collect::<Vec<_>>();

        while let Some(slot) = pending.pop() {
            if !reachable.insert(slot) {
                continue;
            }
            self.committed.extend_dependencies(slot, &mut pending);
        }

        global.retain(|module| {
            self.committed
                .module_for_source(module.source_id())
                .is_some_and(|slot| reachable.contains(slot))
        });
        // The traversal exhausted this buffer. Reuse it for reverse unload order.
        Ok(self.committed.remove_unreachable(&reachable, pending))
    }

    /// Returns a breadth-first snapshot of `root` and its dependencies.
    ///
    /// Keep a [`ModuleLease`] for `root` active while using its code. Cloning
    /// the scope does not prevent finalization after [`release`](Self::release).
    pub fn load_group(&mut self, root: ModuleId) -> Result<ModuleScope<Arch>> {
        let root_slot = self.committed.module_slot(root)?;
        Ok(self.committed.load_group(root_slot))
    }
}

/// A validated, read-only view of a committed module in a [`LinkContext`].
pub struct ModuleRef<'a, Meta = (), Arch: RelocationArch = NativeArch> {
    storage: &'a CommittedStorage<Meta, Arch>,
    entry: &'a StoredEntry<Meta, Arch>,
}

impl<'a, Meta, Arch: RelocationArch> ModuleRef<'a, Meta, Arch> {
    /// Borrows the underlying module for the lifetime of the context borrow.
    pub fn as_module(&self) -> &'a dyn Module<Arch> {
        &*self.entry.module
    }

    /// Looks up an optional symbol for the lifetime of the context borrow.
    ///
    /// # Safety
    /// `T` must match the export as required by [`Symbol::from_raw`]. Pass `name`
    /// without NUL bytes. The module must be ready for lookup, including any
    /// IFUNC calls. Keep it initialized while using copied pointers. Use TLS
    /// addresses only on the resolving thread.
    pub unsafe fn get<T>(&self, name: impl AsRef<[u8]>) -> Result<Option<Symbol<'a, T>>> {
        unsafe { self.as_module().get(name) }
    }

    /// Looks up a required symbol and reports its name if missing.
    ///
    /// # Safety
    /// The requirements of [`Self::get`] apply.
    pub unsafe fn require<T>(&self, name: impl AsRef<[u8]>) -> Result<Symbol<'a, T>> {
        unsafe { self.as_module().require(name) }
    }

    /// Looks up an optional symbol with a specific version.
    ///
    /// # Safety
    /// The requirements of [`Self::get`] apply. Pass `version` without NUL bytes.
    #[cfg(feature = "version")]
    pub unsafe fn get_version<T>(
        &self,
        name: impl AsRef<[u8]>,
        version: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'a, T>>> {
        unsafe { self.as_module().get_version(name, version) }
    }

    /// Returns the key under which this module was first registered.
    pub fn key(&self) -> &'a ModuleKey {
        self.entry.entry_key()
    }

    /// Returns the metadata stored in this context.
    pub fn meta(&self) -> &'a Meta {
        self.entry.meta()
    }

    /// Returns the module that first loaded this dependency, if still present.
    /// Roots and manually inserted modules have no loader.
    pub fn loader(&self) -> Option<ModuleId> {
        self.entry
            .loader()
            .map(|slot| self.storage.make_module_id(slot))
    }

    /// Iterates direct dependencies in declaration order.
    pub fn direct_deps(&self) -> impl Iterator<Item = ModuleId> + 'a + use<'a, Meta, Arch> {
        let storage = self.storage;
        self.entry
            .direct_deps()
            .iter()
            .map(move |&slot| storage.make_module_id(slot))
    }

    /// Snapshots providers retained by runtime symbol bindings.
    pub fn reloc_deps(&self) -> impl Iterator<Item = ModuleId> + use<Meta, Arch> {
        self.as_module()
            .state()
            .with_effects(|bindings, _| {
                bindings
                    .iter()
                    .filter_map(|binding| self.storage.module_for_binding(*binding))
                    .map(|slot| self.storage.make_module_id(slot))
                    .collect::<Vec<_>>()
            })
            .into_iter()
    }
}

impl<Meta, Arch: RelocationArch> core::ops::Deref for ModuleRef<'_, Meta, Arch> {
    type Target = dyn Module<Arch>;

    fn deref(&self) -> &Self::Target {
        self.as_module()
    }
}
