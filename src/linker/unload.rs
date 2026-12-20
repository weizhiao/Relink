use crate::{
    arch::NativeArch,
    image::{ModuleHandle, ModuleScope},
    logging,
    relocation::RelocationArch,
};
use alloc::vec::Vec;
use core::fmt;

// A destructor can make the first call through a PLT slot. Run it
// while the entire group and its lookup scopes are still alive.
pub(super) fn finalize<Arch: RelocationArch>(module: &ModuleHandle<Arch>) {
    if let Err(err) = module.finalize() {
        logging::error!(
            "finalization failed for {}: {err}",
            module.search().name().escape_ascii()
        );
    }
}

// Keep metadata and lazy lookup scopes alive until all finalizers have run.
pub(super) struct DetachedModule<Meta, Arch: RelocationArch> {
    pub(super) module: ModuleHandle<Arch>,
    pub(super) managed: bool,
    pub(super) _scope: Option<ModuleScope<Arch>>,
    pub(super) _meta: Meta,
}

/// Modules detached by [`LinkContext::release_deferred`](super::LinkContext::release_deferred).
///
/// Drop this batch after releasing external locks. Even during unwinding,
/// dropping it runs linker-managed finalizers in reverse lifecycle order
/// before releasing handles and metadata. Finalization errors are logged.
#[must_use = "dropping the batch runs its finalizers immediately"]
pub struct PendingUnload<Meta = (), Arch: RelocationArch = NativeArch>(
    pub(super) Vec<DetachedModule<Meta, Arch>>,
);

impl<Meta, Arch: RelocationArch> Drop for PendingUnload<Meta, Arch> {
    fn drop(&mut self) {
        for entry in &self.0 {
            if entry.managed {
                finalize(&entry.module);
            }
        }
    }
}

impl<Meta, Arch: RelocationArch> fmt::Debug for PendingUnload<Meta, Arch> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingUnload")
            .field("modules", &self.0.len())
            .finish()
    }
}
