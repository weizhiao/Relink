use super::{
    ExternalModule,
    context::LinkContext,
    storage::{ModuleKey, ModuleLease, ModuleSlot, StoredEntry},
};
use crate::{
    LinkContextError, LinkerError, Result, arch::NativeArch, image::ModuleInstanceId,
    input::ModuleSourceId, relocation::RelocationArch, tls::TlsResolver,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

struct PreparedModule<Meta, Arch: RelocationArch> {
    key: ModuleKey,
    instance: ModuleInstanceId,
    module: ExternalModule<Arch>,
    deps: Box<[ModuleInstanceId]>,
    direct_deps: Box<[ModuleSlot]>,
    meta: Meta,
}

/// An external module and its direct dependencies in a [`LinkContext`].
///
/// Dependencies use concrete module instance identities rather than source ids
/// or names. This preserves bindings across unload/reload cycles and remains
/// unambiguous when several modules share a key. Use [`LinkContext::add_alias`]
/// separately for additional names.
pub struct ModuleSpec<Meta = (), Arch: RelocationArch = NativeArch> {
    key: ModuleKey,
    module: ExternalModule<Arch>,
    deps: Box<[ModuleInstanceId]>,
    meta: Meta,
}

impl<Arch> ModuleSpec<(), Arch>
where
    Arch: RelocationArch,
{
    /// Associates an external module with a lookup key.
    #[inline]
    pub fn new(key: impl Into<ModuleKey>, module: impl Into<ExternalModule<Arch>>) -> Self {
        Self::with_meta(key, module, ())
    }
}

impl<Meta, Arch> ModuleSpec<Meta, Arch>
where
    Arch: RelocationArch,
{
    /// Associates an external module with a lookup key and context-specific metadata.
    #[inline]
    pub fn with_meta(
        key: impl Into<ModuleKey>,
        module: impl Into<ExternalModule<Arch>>,
        meta: Meta,
    ) -> Self {
        Self {
            key: key.into(),
            module: module.into(),
            deps: Box::new([]),
            meta,
        }
    }

    /// Sets the direct dependency instances of this node.
    #[inline]
    pub fn dependencies(mut self, deps: impl IntoIterator<Item = ModuleInstanceId>) -> Self {
        self.deps = deps.into_iter().collect();
        self
    }
}

impl<Meta, Arch, Tls> LinkContext<Meta, Arch, Tls>
where
    Arch: RelocationArch,
    Tls: TlsResolver<Arch>,
{
    /// Registers an [`ExternalModule`] and acquires a lease for it.
    ///
    /// This is the single-node form of [`insert_batch`](Self::insert_batch).
    #[inline]
    pub fn insert(&mut self, module: ModuleSpec<Meta, Arch>) -> Result<ModuleLease> {
        Ok(self
            .insert_batch([module])?
            .into_vec()
            .pop()
            .expect("single-node batch must return one lease"))
    }

    /// Inserts a module graph as one validated batch.
    ///
    /// Dependencies may refer to committed modules or other nodes in the batch,
    /// including cycles. Each input node adds one direct acquisition and returns
    /// one lease in input order. Modules sharing a key become ordered lookup
    /// candidates. Sources must be unique within the batch and absent from this
    /// context, even when the supplied handle is the same instance. Reference
    /// committed modules through dependencies. Use [`Self::add_alias`] for extra names.
    ///
    /// External handles can be shared across compatible contexts. Dynamic
    /// images must be relocated independently with eager binding. Images
    /// loaded by [`crate::Linker`] belong to their original context.
    pub fn insert_batch(
        &mut self,
        modules: impl IntoIterator<Item = ModuleSpec<Meta, Arch>>,
    ) -> Result<Box<[ModuleLease]>> {
        let mut sources = BTreeSet::<ModuleSourceId>::new();
        let mut instances = BTreeSet::new();
        let modules = modules.into_iter();
        let mut planned = Vec::with_capacity(modules.size_hint().0);

        // Collect and admit the complete batch before following forward edges.
        for ModuleSpec {
            key,
            module,
            deps,
            meta,
        } in modules
        {
            self.committed.ensure_domain(module.domain_id())?;
            let instance = module.state().instance_id();
            let source = instance.source_id();
            if !sources.insert(source) || self.committed.module_for_source(source).is_some() {
                return Err(
                    LinkerError::context(LinkContextError::SourceOccupied { source }).into(),
                );
            }
            module.ensure_live()?;
            instances.insert(instance);
            planned.push(PreparedModule {
                key,
                instance,
                module,
                deps,
                meta,
                direct_deps: Box::new([]),
            });
        }

        // Each new node is checked once, including cycles and forward edges.
        // Previously committed nodes already passed the same admission checks.
        let mut requested_pins = BTreeSet::new();
        for node in &planned {
            node.module.state().with_effects(|bindings, pins| {
                for &id in node.deps.iter().chain(bindings).chain(pins) {
                    if !instances.contains(&id) && self.committed.module_for_binding(id).is_none() {
                        return Err(LinkerError::context(LinkContextError::DependencyMissing {
                            id,
                        }));
                    }
                }
                requested_pins.extend(pins.iter().copied());
                Ok(())
            })?;
        }

        // All fallible admission is complete. Assign slots, resolve edges, then
        // publish in input order so leases and duplicate-key ordering stay stable.
        self.committed.reclaim_returned_slots();
        let mut slots = BTreeMap::new();
        for node in &planned {
            slots.insert(node.instance, self.committed.alloc_module());
        }
        let resolve = |id: ModuleInstanceId| {
            slots
                .get(&id)
                .copied()
                .or_else(|| self.committed.module_for_binding(id))
                .expect("validated dependency must have a module slot")
        };
        for node in &mut planned {
            node.direct_deps = node.deps.iter().copied().map(&resolve).collect();
        }
        let pins = requested_pins.into_iter().map(resolve).collect::<Vec<_>>();
        let mut leases = Vec::with_capacity(planned.len());
        self.committed.publish(planned.len(), |publication| {
            for node in planned {
                let slot = slots[&node.instance];
                let id = publication.insert(
                    slot,
                    StoredEntry::external(
                        node.key.clone(),
                        node.module,
                        node.direct_deps,
                        node.meta,
                    ),
                );
                publication.bind_key(node.key, slot);
                leases.push(ModuleLease::new(id));
            }
            for slot in pins {
                publication.pin(slot);
            }
        });
        Ok(leases.into_boxed_slice())
    }
}
