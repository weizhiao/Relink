use super::{
    ExternalModule,
    context::LinkContext,
    session::PendingSources,
    storage::{ModuleKey, ModuleLease, StoredEntry},
};
use crate::{
    LinkContextError, LinkerError, Result, arch::NativeArch, image::ModuleInstanceId,
    relocation::RelocationArch, tls::TlsResolver,
};
use alloc::{boxed::Box, vec::Vec};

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
    ///
    /// # Panics
    /// Panics on overlapping mappings as described by [`Self::insert_batch`].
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
    ///
    /// # Errors
    /// Rejects incompatible domains, duplicate sources, uninitialized modules
    /// and missing dependency instances before publishing the batch.
    ///
    /// # Panics
    /// All non-empty ranges must be disjoint, including those of the same
    /// image and modules already in the context. Overlap panics during
    /// publication and may leave the context partially updated.
    pub fn insert_batch(
        &mut self,
        modules: impl IntoIterator<Item = ModuleSpec<Meta, Arch>>,
    ) -> Result<Box<[ModuleLease]>> {
        let mut sources = PendingSources::new(self.committed.reservation_returns());
        let modules = modules.into_iter();
        let mut planned = Vec::with_capacity(modules.size_hint().0);

        // Reserve the whole batch before following forward edges or cycles.
        // PendingSources returns every slot if validation fails.
        for spec in modules {
            self.committed.ensure_domain(spec.module.domain_id())?;
            let id = spec.module.state().instance_id();
            let source = id.source_id();
            if sources.contains(source) || self.committed.module_for_source(source).is_some() {
                return Err(
                    LinkerError::context(LinkContextError::SourceOccupied { source }).into(),
                );
            }
            ExternalModule::ensure_initialized(&spec.module)?;
            let slot = sources.reserve(&mut self.committed, id, None);
            planned.push((slot, spec));
        }

        let mut pins = Vec::new();
        let mut entries = Vec::with_capacity(planned.len());
        for (slot, spec) in planned {
            let deps = spec
                .deps
                .iter()
                .map(|&id| sources.resolve(&self.committed, id))
                .collect::<Result<_>>()?;
            sources.validate_bindings(&self.committed, spec.module.as_ref(), &mut pins)?;
            entries.push((slot, spec.key, spec.module, deps, spec.meta));
        }
        let mut leases = Vec::with_capacity(entries.len());
        self.committed.publish(entries.len(), |publication| {
            for (slot, key, module, deps, meta) in entries {
                let id = publication
                    .insert(slot, StoredEntry::inserted(key.clone(), module, deps, meta));
                publication.bind_key(key, slot);
                leases.push(ModuleLease::new(id));
            }
            for slot in pins {
                publication.pin(slot);
            }
        });
        sources.disarm();
        Ok(leases.into_boxed_slice())
    }
}
