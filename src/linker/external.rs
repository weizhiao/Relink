use crate::{
    Error, LinkContextError, LinkerError, Result,
    arch::NativeArch,
    custom_error,
    image::{LoadedCore, Module, ModuleHandle, ResolveHook, SyntheticModule},
    memory::RegionAccess,
    relocation::RelocationArch,
    tls::TlsResolver,
};
use core::ops::Deref;

/// A module whose lifetime is managed outside the linker.
///
/// Clone this handle to register the same instance in compatible contexts
/// through [`ModuleSpec`](super::ModuleSpec) or [`ResolvedKey::module`](super::ResolvedKey::module).
/// Host and synthetic modules convert directly. Use [`Self::try_from`] for
/// a [`LoadedCore`] relocated independently without lazy binding.
///
/// ```
/// use elf_loader::{LinkContext, image::SyntheticModule, linker::{ExternalModule, ModuleSpec}};
///
/// # fn main() -> elf_loader::Result<()> {
/// let mut a = LinkContext::for_process();
/// let mut b = LinkContext::for_process();
/// let host = ExternalModule::from(SyntheticModule::new(a.domain(), "host", []));
/// let first = a.insert(ModuleSpec::new("host", host.clone()))?;
/// let second = b.insert(ModuleSpec::new("host", host))?;
/// assert!(a.module(first.id())?.ptr_eq(b.module(second.id())?));
/// drop(a.release(first)?);
/// drop(b.release(second)?);
/// # Ok(())
/// # }
/// ```
///
/// A [`ModuleHandle`] borrowed from a lookup scope keeps the allocation
/// alive, but its original context can still run the finalizer.
///
/// ```compile_fail,E0277
/// use elf_loader::{image::ModuleHandle, linker::ModuleSpec};
/// fn register(handle: ModuleHandle) {
///     let _: ModuleSpec = ModuleSpec::new("plugin", handle);
/// }
/// ```
pub struct ExternalModule<Arch: RelocationArch = NativeArch>(ModuleHandle<Arch>);

impl<Arch: RelocationArch> ExternalModule<Arch> {
    /// Wraps a custom module for registration in multiple contexts.
    ///
    /// # Safety
    /// The module must be fully relocated and independently owned. It must
    /// not be managed by a linker or depend on deferred symbol lookup.
    /// Keep its code, data, TLS and all symbol providers valid until the
    /// last use in every context, including calls from finalizers.
    pub unsafe fn from_handle_unchecked(handle: ModuleHandle<Arch>) -> Self {
        Self(handle)
    }

    pub(super) fn ensure_live(&self) -> Result<()> {
        if self.state().is_finalized() {
            return Err(custom_error("cannot insert a finalized module"));
        }
        Ok(())
    }
}

impl<Arch: RelocationArch> Clone for ExternalModule<Arch> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Arch: RelocationArch> Deref for ExternalModule<Arch> {
    type Target = ModuleHandle<Arch>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<Arch: RelocationArch> From<ExternalModule<Arch>> for ModuleHandle<Arch> {
    fn from(module: ExternalModule<Arch>) -> Self {
        module.0
    }
}

#[cfg(relink_host)]
impl From<crate::host::HostModule> for ExternalModule {
    fn from(module: crate::host::HostModule) -> Self {
        Self(module.into())
    }
}

impl<Arch, D, R> From<SyntheticModule<Arch, D, R>> for ExternalModule<Arch>
where
    Arch: RelocationArch,
    D: Send + Sync + 'static,
    R: ResolveHook<Arch> + 'static,
{
    fn from(module: SyntheticModule<Arch, D, R>) -> Self {
        Self(module.into())
    }
}

impl<D, Arch, R, Tls> TryFrom<LoadedCore<D, Arch, R, Tls>> for ExternalModule<Arch>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    type Error = Error;

    /// Retains the local lookup scope along with the image. A lazy image
    /// returns [`LinkContextError::LazyBindingImport`] even after all slots resolve.
    fn try_from(module: LoadedCore<D, Arch, R, Tls>) -> Result<Self> {
        if module.lazy_lookup.get().is_some() {
            return Err(LinkerError::context(LinkContextError::LazyBindingImport {
                id: module.state().instance_id(),
            })
            .into());
        }
        Ok(Self(module.into()))
    }
}
