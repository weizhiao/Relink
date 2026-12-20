use super::{
    ExternalModule,
    unload::{DetachedModule, PendingUnload},
};
use crate::{
    LinkContextError, LinkerError, Result,
    arch::NativeArch,
    entity::{EntityRef, EntitySet, PrimaryMap},
    image::{CoreRuntimeModule, Module, ModuleHandle, ModuleInstanceId, ModuleScope},
    input::{ModuleSourceId, Path, PathBuf},
    linker::AddressIndex,
    relocation::RelocationArch,
    runtime::DomainId,
    sync::{Arc, AtomicUsize, Ordering, arc_unsize},
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    string::String,
    vec::Vec,
};
use core::{
    borrow::Borrow,
    fmt::{self, Display},
    ops::Deref,
};
use spin::Mutex;

/// Logical name used to address a module inside a [`LinkContext`](super::LinkContext).
///
/// A key is an ordered lookup name such as a resolved path, `DT_SONAME`, or
/// `DT_NEEDED` name. Physical module identity is tracked separately by
/// [`ModuleSourceId`], so several modules may be registered under one key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleKey(Arc<[u8]>);

impl ModuleKey {
    /// Creates a key from a loader-visible name or path.
    #[inline]
    pub fn new(value: impl AsRef<[u8]>) -> Self {
        Self(Arc::from(value.as_ref()))
    }

    /// Returns the key as a byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for ModuleKey {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for ModuleKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Borrow<[u8]> for ModuleKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Display for ModuleKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.escape_ascii().fmt(f)
    }
}

impl From<&str> for ModuleKey {
    #[inline]
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for ModuleKey {
    #[inline]
    fn from(value: String) -> Self {
        Self::from(value.into_bytes())
    }
}

impl From<&[u8]> for ModuleKey {
    #[inline]
    fn from(value: &[u8]) -> Self {
        Self::new(value)
    }
}

impl From<Vec<u8>> for ModuleKey {
    #[inline]
    fn from(value: Vec<u8>) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&Path> for ModuleKey {
    #[inline]
    fn from(path: &Path) -> Self {
        Self::new(path.as_bytes())
    }
}

impl From<PathBuf> for ModuleKey {
    #[inline]
    fn from(value: PathBuf) -> Self {
        Self(Arc::from(value.into_bytes()))
    }
}

/// Symbol-namespace identity of a [`LinkContext`](super::LinkContext).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextId(usize);

impl ContextId {
    #[inline]
    pub(crate) fn fresh() -> Self {
        static NEXT_CONTEXT_ID: AtomicUsize = AtomicUsize::new(1);

        let id = NEXT_CONTEXT_ID.fetch_add(1, Ordering::Relaxed);
        assert!(id != 0, "link context id counter overflowed");
        Self(id)
    }
}

impl Display for ContextId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct ModuleSlot(usize);

impl EntityRef for ModuleSlot {
    fn new(index: usize) -> Self {
        Self(index)
    }

    fn index(self) -> usize {
        self.0
    }
}

/// Breadth-first traversal in dependency declaration order, including the root.
pub(super) struct LoadGroup {
    queue: VecDeque<ModuleSlot>,
    seen: EntitySet<ModuleSlot>,
}

impl LoadGroup {
    pub(super) fn new(root: ModuleSlot) -> Self {
        Self {
            queue: VecDeque::from([root]),
            seen: [root].into_iter().collect(),
        }
    }

    pub(super) fn next(&mut self) -> Option<ModuleSlot> {
        self.queue.pop_front()
    }

    pub(super) fn extend(&mut self, deps: &[ModuleSlot]) {
        self.queue
            .extend(deps.iter().copied().filter(|&dep| self.seen.insert(dep)));
    }
}

/// Identity of one committed module incarnation in a
/// [`LinkContext`](super::LinkContext).
///
/// An id becomes stale after its module is unloaded, even if the same key is
/// loaded again later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleId {
    context: ContextId,
    slot: ModuleSlot,
    generation: u32,
}

impl ModuleId {
    #[inline]
    const fn from_slot(context: ContextId, slot: ModuleSlot, generation: u32) -> Self {
        Self {
            context,
            slot,
            generation,
        }
    }
}

impl Display for ModuleId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{} in link context {}",
            self.slot.0, self.generation, self.context
        )
    }
}

/// A module acquisition returned by loading, insertion, or explicit acquisition.
///
/// Pass it to [`LinkContext::release`](super::LinkContext::release) when finished.
/// Dropping a lease leaves the module acquired until the context is dropped.
/// [`LoadResult`](super::LoadResult) carries the IDs of newly loaded modules
/// in `T`. Insertion and explicit acquisition use `()`.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a module lease must eventually be released"]
pub struct ModuleLease<T = ()> {
    id: ModuleId,
    data: T,
}

/// A root lease with the IDs of modules newly published by this load.
///
/// [`ModuleLease::id`] identifies the root even if it was already loaded.
///
/// Pass the result directly to [`LinkContext::release`](crate::LinkContext::release)
/// or [`LinkContext::pin`](crate::LinkContext::pin). Dropping it leaves the root acquired.
pub type LoadResult = ModuleLease<Box<[ModuleId]>>;

impl LoadResult {
    pub(super) fn from_load(lease: ModuleLease, modules: Box<[ModuleId]>) -> Self {
        Self {
            id: lease.id(),
            data: modules,
        }
    }

    /// Returns new module IDs in load order. Reusing a root returns an empty slice.
    pub fn modules(&self) -> &[ModuleId] {
        &self.data
    }

    /// Separates the root lease from the list of newly loaded modules.
    pub fn into_parts(self) -> (ModuleLease, Box<[ModuleId]>) {
        (ModuleLease::new(self.id), self.data)
    }
}

/// A context rejected a lease-consuming operation. Retry with the original acquisition.
#[derive(Debug)]
pub struct LeaseError<T = ModuleLease> {
    /// Reason the context rejected the acquisition.
    pub error: crate::Error,
    /// Lease or load result returned to the caller.
    pub acquisition: T,
}

impl<T> Display for LeaseError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl<T: fmt::Debug> core::error::Error for LeaseError<T> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Propagating only the underlying error discards the returned acquisition.
impl<T> From<LeaseError<T>> for crate::Error {
    fn from(rejected: LeaseError<T>) -> Self {
        rejected.error
    }
}

impl ModuleLease {
    #[inline]
    pub(super) const fn new(id: ModuleId) -> Self {
        Self { id, data: () }
    }
}

impl<T> ModuleLease<T> {
    /// Returns the identity of the acquired module.
    #[inline]
    pub const fn id(&self) -> ModuleId {
        self.id
    }
}

pub(super) type ReservationReturns = Arc<Mutex<Vec<ModuleSlot>>>;

pub(crate) struct CommittedStorage<Meta = (), Arch: RelocationArch = NativeArch> {
    context: ContextId,
    domain: DomainId,
    bindings: BTreeMap<ModuleKey, Vec<ModuleSlot>>,
    sources: BTreeMap<ModuleSourceId, ModuleSlot>,
    entries: PrimaryMap<ModuleSlot, ModuleCell<Meta, Arch>>,
    lifecycle: Vec<ModuleSlot>,
    free_slots: Vec<ModuleSlot>,
    reservation_returns: ReservationReturns,
    pub(super) addresses: Arc<AddressIndex>,
}

impl<Meta, Arch> CommittedStorage<Meta, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    pub(crate) fn new(context: ContextId, domain: DomainId) -> Self {
        Self {
            context,
            domain,
            bindings: BTreeMap::new(),
            sources: BTreeMap::new(),
            entries: PrimaryMap::default(),
            lifecycle: Vec::new(),
            free_slots: Vec::new(),
            reservation_returns: Arc::new(Mutex::new(Vec::new())),
            addresses: Arc::new(AddressIndex::default()),
        }
    }

    #[inline]
    pub(crate) const fn context(&self) -> ContextId {
        self.context
    }

    #[inline]
    pub(crate) const fn domain(&self) -> DomainId {
        self.domain
    }

    pub(crate) fn ensure_domain(&self, domain: DomainId) -> Result<()> {
        self.domain.ensure(domain)
    }

    #[inline]
    pub(super) fn make_module_id(&self, slot: ModuleSlot) -> ModuleId {
        ModuleId::from_slot(self.context, slot, self.entries[slot].generation)
    }

    #[inline]
    pub(super) fn module_slot(&self, id: ModuleId) -> Result<ModuleSlot> {
        self.checked_module(id).map(|_| id.slot)
    }

    #[inline]
    pub(super) fn contains_id(&self, id: ModuleId) -> Result<bool> {
        Ok(self.find_by_id(id)?.is_some())
    }

    #[inline]
    pub(super) fn checked_module(&self, id: ModuleId) -> Result<&StoredEntry<Meta, Arch>> {
        self.find_by_id(id)?
            .ok_or_else(|| LinkerError::context(LinkContextError::StaleModuleId { id }).into())
    }

    #[inline]
    fn find_by_id(&self, id: ModuleId) -> Result<Option<&StoredEntry<Meta, Arch>>> {
        if id.context != self.context {
            return Err(
                LinkerError::context(LinkContextError::ModuleContextMismatch {
                    id,
                    expected: self.context,
                })
                .into(),
            );
        }
        Ok(self
            .entries
            .get(id.slot)
            .filter(|cell| cell.generation == id.generation)
            .and_then(|cell| cell.entry.as_ref()))
    }

    #[inline]
    pub(super) fn module(&self, slot: ModuleSlot) -> Option<&StoredEntry<Meta, Arch>> {
        self.entries.get(slot)?.entry.as_ref()
    }

    #[inline]
    pub(super) fn module_mut(&mut self, slot: ModuleSlot) -> Option<&mut StoredEntry<Meta, Arch>> {
        self.entries.get_mut(slot)?.entry.as_mut()
    }

    #[inline]
    pub(super) fn module_for_key(&self, key: impl AsRef<[u8]>) -> Option<ModuleSlot> {
        let module = self.bindings.get(key.as_ref())?.first().copied()?;
        debug_assert!(
            self.contains_module(module),
            "key bindings must only contain committed modules"
        );
        Some(module)
    }

    #[inline]
    pub(super) fn contains_module(&self, slot: ModuleSlot) -> bool {
        self.entries
            .get(slot)
            .is_some_and(|cell| cell.entry.is_some())
    }

    #[inline]
    pub(super) fn module_for_source(&self, source: ModuleSourceId) -> Option<ModuleSlot> {
        self.sources.get(&source).copied()
    }

    #[inline]
    pub(super) fn module_for_binding(&self, binding: ModuleInstanceId) -> Option<ModuleSlot> {
        let slot = self.module_for_source(binding.source_id())?;
        (binding == self.module(slot)?.module.state().instance_id()).then_some(slot)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.lifecycle.is_empty()
    }

    #[inline]
    pub(crate) fn lifecycle(&self) -> impl DoubleEndedIterator<Item = ModuleSlot> + '_ {
        self.lifecycle.iter().copied()
    }

    pub(crate) fn bind_key(&mut self, key: ModuleKey, module: ModuleSlot) {
        let entry = self
            .entries
            .get_mut(module)
            .and_then(|cell| cell.entry.as_mut())
            .expect("key bindings must refer to committed modules");
        let binding = self.bindings.entry(key);
        if let Entry::Occupied(binding) = &binding
            && binding.get().contains(&module)
        {
            return;
        }
        let alias = (binding.key() != &entry.entry_key).then(|| binding.key().clone());
        binding
            .or_insert_with(|| Vec::with_capacity(1))
            .push(module);
        if let Some(alias) = alias {
            debug_assert!(!entry.aliases.contains(&alias));
            entry.aliases.push(alias);
        }
    }

    // Callers validate the whole batch before entering publication. Insertions
    // record lifecycle order directly; address indexing runs once per batch.
    pub(crate) fn publish<R>(
        &mut self,
        additional: usize,
        publish: impl FnOnce(&mut Publication<'_, Meta, Arch>) -> R,
    ) -> R {
        let start = self.lifecycle.len();
        self.lifecycle.reserve(additional);
        let result = publish(&mut Publication { storage: self });
        let added = &self.lifecycle[start..];
        if added.is_empty() {
            return result;
        }
        let entries = &self.entries;
        let context = self.context;
        Arc::make_mut(&mut self.addresses).extend(added.iter().map(|&slot| {
            let cell = &entries[slot];
            let entry = cell.entry.as_ref().expect("published module must exist");
            (
                ModuleId::from_slot(context, slot, cell.generation),
                entry.module.memory(),
            )
        }));
        result
    }

    // Global membership lasts until this entry is removed. Traversal must
    // still visit the dependencies of an already visible module.
    pub(super) fn promote_global(
        &mut self,
        slot: ModuleSlot,
        global: &mut ModuleScope<Arch>,
    ) -> &[ModuleSlot] {
        let entry = self.entries[slot]
            .entry
            .as_mut()
            .expect("global module must be committed");
        if !entry.global {
            global.push_admitted(entry.module.handle());
            entry.global = true;
        }
        &entry.direct_deps
    }

    pub(super) fn extend_global(
        &mut self,
        modules: &[ModuleId],
        global: &mut ModuleScope<Arch>,
    ) -> Result<()> {
        for &id in modules {
            self.checked_module(id)?;
        }
        for id in modules {
            self.promote_global(id.slot, global);
        }
        Ok(())
    }

    pub(crate) fn reservation_returns(&self) -> ReservationReturns {
        Arc::clone(&self.reservation_returns)
    }

    pub(crate) fn reclaim_returned_slots(&mut self) {
        let mut returned = self.reservation_returns.lock();
        for slot in returned.drain(..) {
            assert!(
                self.entries[slot].entry.is_none(),
                "returned reservation must be vacant"
            );
            self.free_slots.push(slot);
        }
    }

    pub(crate) fn alloc_module(&mut self) -> ModuleSlot {
        if let Some(slot) = self.free_slots.pop() {
            return slot;
        }
        self.entries.push(ModuleCell {
            generation: 0,
            entry: None,
        })
    }

    /// Direct dependency edges are immutable for a committed instance.
    pub(super) fn load_group(&mut self, root: ModuleSlot) -> ModuleScope<Arch> {
        let entry = self
            .module(root)
            .expect("load group root must be committed");
        if let Some(scope) = &entry.load_group {
            return scope.clone();
        }

        let mut members = Vec::new();
        let mut group = LoadGroup::new(root);
        while let Some(slot) = group.next() {
            let module = self
                .module(slot)
                .expect("load group members must be committed");
            members.push(module.module.handle());
            group.extend(module.direct_deps());
        }
        let scope = ModuleScope::from_admitted(self.domain, members);
        self.entries[root]
            .entry
            .as_mut()
            .expect("load group root must be committed")
            .load_group = Some(scope.clone());
        scope
    }

    pub(super) fn remove_unreachable(
        &mut self,
        reachable: &EntitySet<ModuleSlot>,
        mut order: Vec<ModuleSlot>,
    ) -> PendingUnload<Meta, Arch> {
        debug_assert!(order.is_empty());
        order.extend(
            self.lifecycle()
                .rev()
                .filter(|&slot| !reachable.contains(slot)),
        );

        if order.is_empty() {
            return PendingUnload(Vec::new());
        }
        let modules = order.iter().map(|&slot| self.remove(slot)).collect();
        self.lifecycle.retain(|slot| {
            let Some(entry) = self.entries[*slot].entry.as_mut() else {
                return false;
            };
            // A surviving dependency can outlive its loader and its slot can be reused.
            entry.loader = entry.loader.filter(|&loader| reachable.contains(loader));
            true
        });
        Arc::make_mut(&mut self.addresses).retain(|id| reachable.contains(id.slot));

        // Reuse the unload order if the empty free list would otherwise grow.
        // Its traversal capacity stays available for later slot reuse.
        if self.free_slots.is_empty() && self.free_slots.capacity() < order.len() {
            self.free_slots = order;
        } else {
            self.free_slots.extend(order);
        }
        PendingUnload(modules)
    }

    pub(super) fn extend_dependencies(&self, slot: ModuleSlot, pending: &mut Vec<ModuleSlot>) {
        let entry = self.module(slot).expect("dependency must be committed");
        pending.extend(entry.lifetime_deps());
        entry.module.state().with_effects(|bindings, _| {
            pending.extend(
                bindings
                    .iter()
                    .filter_map(|id| self.module_for_binding(*id)),
            );
        });
    }

    #[inline]
    fn remove(&mut self, slot: ModuleSlot) -> DetachedModule<Meta, Arch> {
        let entry = self.entries[slot]
            .entry
            .take()
            .expect("unload order must refer to a committed module");
        for key in core::iter::once(entry.entry_key).chain(entry.aliases) {
            let Entry::Occupied(mut binding) = self.bindings.entry(key) else {
                panic!("module key must have a binding list");
            };
            binding.get_mut().retain(|candidate| *candidate != slot);
            if binding.get().is_empty() {
                binding.remove();
            }
        }
        let indexed = self
            .sources
            .remove(&entry.module.source_id())
            .expect("committed module must have a source entry");
        assert_eq!(indexed, slot, "module source must refer to its slot");
        DetachedModule {
            module: entry.module,
            _scope: entry.load_group,
            _meta: entry.meta,
        }
    }
}

pub(super) struct Publication<'a, Meta, Arch: RelocationArch> {
    storage: &'a mut CommittedStorage<Meta, Arch>,
}

impl<Meta, Arch: RelocationArch> Publication<'_, Meta, Arch> {
    pub(crate) fn insert(&mut self, slot: ModuleSlot, entry: StoredEntry<Meta, Arch>) -> ModuleId {
        let source = entry.module.source_id();
        assert!(
            !self.storage.sources.contains_key(&source),
            "module source is already committed"
        );
        let cell = &mut self.storage.entries[slot];
        assert!(cell.entry.is_none(), "module slot is already committed");
        cell.advance_generation();
        cell.entry = Some(entry);
        self.storage.sources.insert(source, slot);
        self.storage.lifecycle.push(slot);
        self.storage.make_module_id(slot)
    }

    #[inline]
    pub(crate) fn bind_key(&mut self, key: ModuleKey, slot: ModuleSlot) {
        self.storage.bind_key(key, slot);
    }

    #[inline]
    pub(crate) fn pin(&mut self, slot: ModuleSlot) {
        self.storage
            .module_mut(slot)
            .expect("published pin must refer to a committed module")
            .pin();
    }
}

struct ModuleCell<Meta = (), Arch: RelocationArch = NativeArch> {
    // A vacant slot rejects all ids. Publication assigns a new generation on reuse.
    generation: u32,
    entry: Option<StoredEntry<Meta, Arch>>,
}

impl<Meta, Arch: RelocationArch> ModuleCell<Meta, Arch> {
    #[inline]
    fn advance_generation(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("module generation overflowed");
    }
}

// Only the linker keeps the ability to initialize and finalize its images.
// Scope snapshots receive a plain ModuleHandle for either kind of entry.
pub(super) enum EntryModule<Arch: RelocationArch> {
    Managed(Arc<dyn CoreRuntimeModule<Arch>>),
    External(ExternalModule<Arch>),
}

impl<Arch: RelocationArch> EntryModule<Arch> {
    pub(super) fn handle(&self) -> ModuleHandle<Arch> {
        match self {
            Self::Managed(core) => {
                ModuleHandle::from_shared(arc_unsize!(Arc::clone(core) => dyn Module<Arch>))
            }
            Self::External(module) => module.clone().into(),
        }
    }

    pub(super) fn source_id(&self) -> ModuleSourceId {
        self.state().instance_id().source_id()
    }

    pub(super) fn finalize(&self) {
        if let Self::Managed(core) = self
            && let Err(err) = core.finalize()
        {
            crate::logging::error!(
                "finalization failed for {}: {err}",
                core.search().name().escape_ascii()
            );
        }
    }
}

impl<Arch: RelocationArch> Deref for EntryModule<Arch> {
    type Target = dyn Module<Arch>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Managed(core) => core.as_ref(),
            Self::External(module) => module.as_ref(),
        }
    }
}

pub(super) struct StoredEntry<Meta = (), Arch: RelocationArch = NativeArch> {
    entry_key: ModuleKey,
    aliases: Vec<ModuleKey>,
    pub(super) module: EntryModule<Arch>,
    loader: Option<ModuleSlot>,
    direct_deps: Box<[ModuleSlot]>,
    // A lifetime edge only. It must not change DT_NEEDED or symbol lookup order.
    lazy_root: Option<ModuleSlot>,
    // Cached breadth-first group, also backing lazy lookup through finalization.
    pub(super) load_group: Option<ModuleScope<Arch>>,
    global: bool,
    roots: usize,
    pins: usize,
    meta: Meta,
}

impl<Meta, Arch> StoredEntry<Meta, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    pub(super) const fn entry_key(&self) -> &ModuleKey {
        &self.entry_key
    }

    #[inline]
    pub(super) const fn loader(&self) -> Option<ModuleSlot> {
        self.loader
    }

    #[inline]
    pub(super) fn direct_deps(&self) -> &[ModuleSlot] {
        &self.direct_deps
    }

    #[inline]
    pub(super) fn lifetime_deps(&self) -> impl Iterator<Item = ModuleSlot> + '_ {
        self.direct_deps.iter().copied().chain(self.lazy_root)
    }

    #[inline]
    pub(super) const fn is_root(&self) -> bool {
        self.pins != 0 || self.roots != 0
    }

    #[inline]
    pub(super) const fn meta(&self) -> &Meta {
        &self.meta
    }

    #[inline]
    pub(super) fn acquire_root(&mut self) {
        self.roots = self
            .roots
            .checked_add(1)
            .expect("module acquisition count overflow");
    }

    #[inline]
    pub(super) fn release_root(&mut self) -> usize {
        self.roots = self
            .roots
            .checked_sub(1)
            .expect("module lease must represent a direct acquisition");
        self.roots
    }

    #[inline]
    pub(super) fn pin(&mut self) {
        self.pins = self.pins.checked_add(1).expect("module pin count overflow");
    }

    #[inline]
    pub(super) fn unpin(&mut self) {
        self.pins = self
            .pins
            .checked_sub(1)
            .expect("module must have a matching pin");
    }

    #[inline]
    pub(super) fn meta_mut(&mut self) -> &mut Meta {
        &mut self.meta
    }

    /// Direct insertion acquires one lease for every external module.
    pub(super) fn inserted(
        key: ModuleKey,
        module: ExternalModule<Arch>,
        direct_deps: Box<[ModuleSlot]>,
        meta: Meta,
    ) -> Self {
        Self {
            roots: 1,
            ..Self::new(
                key,
                EntryModule::External(module),
                None,
                direct_deps,
                None,
                meta,
            )
        }
    }

    #[inline]
    pub(super) fn new(
        entry_key: ModuleKey,
        module: EntryModule<Arch>,
        loader: Option<ModuleSlot>,
        direct_deps: Box<[ModuleSlot]>,
        lazy_root: Option<ModuleSlot>,
        meta: Meta,
    ) -> Self {
        Self {
            entry_key,
            aliases: Vec::new(),
            module,
            loader,
            direct_deps,
            lazy_root,
            load_group: None,
            global: false,
            roots: 0,
            pins: 0,
            meta,
        }
    }
}

impl<Meta, Arch> Drop for CommittedStorage<Meta, Arch>
where
    Arch: RelocationArch,
{
    fn drop(&mut self) {
        for slot in self.lifecycle().rev() {
            if let Some(entry) = self.module(slot) {
                entry.module.finalize();
            }
        }
        // Release externally owned handles in reverse lifecycle order too.
        for slot in self.lifecycle.iter().rev().copied() {
            if let Some(cell) = self.entries.get_mut(slot) {
                let _ = cell.entry.take();
            }
        }
    }
}
