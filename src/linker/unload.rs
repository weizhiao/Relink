use super::storage::ModuleId;
use crate::{
    arch::NativeArch,
    image::{Module, ModuleHandle, ModuleScope},
    logging,
    relocation::RelocationArch,
};
use alloc::vec::Vec;
use core::{fmt, ops::Deref};

// A destructor can make the first call through a PLT slot. Run it
// while the entire group and its lookup scopes are still alive.
pub(super) fn finalize_managed<Arch: RelocationArch>(module: &ModuleHandle<Arch>, managed: bool) {
    if managed && let Err(err) = module.finalize() {
        logging::error!(
            "finalization failed for {}: {err}",
            module.search().name().escape_ascii()
        );
    }
}

/// One module detached from a link context by [`super::LinkContext::release`].
pub struct UnloadedModule<Meta = (), Arch: RelocationArch = NativeArch> {
    id: ModuleId,
    module: ModuleHandle<Arch>,
    managed: bool,
    _retained: Option<ModuleScope<Arch>>,
    meta: Meta,
}

impl<Meta, Arch> UnloadedModule<Meta, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    pub(super) const fn new(
        id: ModuleId,
        module: ModuleHandle<Arch>,
        managed: bool,
        retained: Option<ModuleScope<Arch>>,
        meta: Meta,
    ) -> Self {
        Self {
            id,
            module,
            managed,
            _retained: retained,
            meta,
        }
    }

    /// Returns the id the module had before it was detached.
    #[inline]
    pub const fn id(&self) -> ModuleId {
        self.id
    }

    /// Borrows the detached module while its unload group retains dependencies.
    #[inline]
    pub fn module(&self) -> &dyn Module<Arch> {
        self.module.as_ref()
    }

    /// Returns metadata detached with this context entry.
    #[inline]
    pub const fn meta(&self) -> &Meta {
        &self.meta
    }
}

impl<Meta, Arch> fmt::Debug for UnloadedModule<Meta, Arch>
where
    Arch: RelocationArch,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnloadedModule")
            .field("id", &self.id)
            .field("name", &self.module().search().name())
            .finish_non_exhaustive()
    }
}

/// Modules made unreachable and detached by [`super::LinkContext::release`].
///
/// The collection retains the complete unload group so finalizers may still
/// call code in dependencies that were detached at the same time. It dereferences
/// to the detached modules in finalization order. Dropping the group runs
/// finalizers for linker-loaded images in that order.
/// Modules supplied by the caller keep their original lifecycle policy.
pub struct UnloadGroup<Meta = (), Arch: RelocationArch = NativeArch> {
    modules: Vec<UnloadedModule<Meta, Arch>>,
}

impl<Meta, Arch> UnloadGroup<Meta, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    pub(super) fn new(modules: Vec<UnloadedModule<Meta, Arch>>) -> Self {
        Self { modules }
    }
}

impl<Meta, Arch: RelocationArch> Drop for UnloadGroup<Meta, Arch> {
    fn drop(&mut self) {
        for entry in &self.modules {
            finalize_managed(&entry.module, entry.managed);
        }
    }
}

impl<Meta, Arch> Deref for UnloadGroup<Meta, Arch>
where
    Arch: RelocationArch,
{
    type Target = [UnloadedModule<Meta, Arch>];

    /// Returns detached modules in finalization order.
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.modules
    }
}

impl<Meta, Arch> fmt::Debug for UnloadGroup<Meta, Arch>
where
    Arch: RelocationArch,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.modules).finish()
    }
}
