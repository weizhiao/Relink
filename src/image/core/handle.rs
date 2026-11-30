use super::{ElfModule, defs::LazyLookup};
use crate::{
    Result,
    arch::NativeArch,
    image::{GlobalScope, LocalScope, Module, ModuleHandle},
    memory::{HostRegion, RegionAccess},
    relocation::{LookupOrder, RelocationArch, SymbolRegistry},
    sync::{Arc, Weak, arc_downgrade_unsize, arc_unsize},
    tls::TlsResolver,
};
use core::{fmt::Debug, ops::Deref};

/// A non-owning reference to an [`ElfCore`].
///
/// `ElfCoreRef` holds a weak reference to the shared core allocation. It is useful
/// when you want to avoid extending the lifetime of a loaded image unnecessarily
/// or need to detect when the image has been dropped.
pub struct ElfCoreRef<
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// Weak reference to the shared core allocation.
    inner: Weak<ElfModule<D, Arch, R, Tls>>,
}

// Keep this impl manual so cloning a weak core handle does not require D, Arch, or R to be Clone.
impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Clone
    for ElfCoreRef<D, Arch, R, Tls>
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    ElfCoreRef<D, Arch, R, Tls>
{
    /// Attempts to upgrade the weak pointer to an [`ElfCore`].
    ///
    /// # Returns
    /// * `Some(ElfCore)` - If the component is still alive and the upgrade is successful.
    /// * `None` - If the [`ElfCore`] has been dropped.
    pub fn upgrade(&self) -> Option<ElfCore<D, Arch, R, Tls>> {
        self.inner.upgrade().map(|inner| ElfCore { inner })
    }
}

/// Typed owning handle for a shared [`ElfModule`].
///
/// Cloning this handle reuses the same module allocation. Read-only module and
/// ELF metadata methods are available through [`Deref`].
pub struct ElfCore<
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// Shared reference to the concrete module allocation.
    pub(crate) inner: Arc<ElfModule<D, Arch, R, Tls>>,
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Clone
    for ElfCore<D, Arch, R, Tls>
{
    /// Clones the [`ElfCore`], incrementing the internal reference count.
    fn clone(&self) -> Self {
        ElfCore {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> ElfCore<D, Arch, R, Tls>
{
    /// Creates a weak reference to this ELF core.
    #[inline]
    pub fn downgrade(&self) -> ElfCoreRef<D, Arch, R, Tls> {
        ElfCoreRef {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Returns a mutable reference to the user-defined data.
    #[inline]
    pub fn user_data_mut(&mut self) -> Option<&mut D> {
        Arc::get_mut(&mut self.inner).map(|inner| &mut inner.user_data)
    }

    /// Installs the weak state needed by lazy symbol lookup.
    #[inline]
    pub(crate) fn set_lazy_lookup(
        &self,
        scope: &LocalScope<Arch>,
        global: Option<&GlobalScope<Arch>>,
        symbols: Option<&Arc<SymbolRegistry<Arch>>>,
        order: LookupOrder,
    ) {
        if self.inner.runtime.lazy_values().is_none() {
            return;
        }
        assert!(
            self.inner
                .lazy_lookup
                .set(LazyLookup {
                    source: arc_downgrade_unsize!(&self.inner => dyn Module<Arch>),
                    scope: scope.downgrade(global),
                    symbols: symbols.map(Arc::downgrade),
                    order,
                })
                .is_ok(),
            "lazy lookup state must be installed only once",
        );
    }

    pub(crate) fn publish_tls(&self) -> Result<()> {
        let Some(module) = self.inner.tls.module() else {
            return Ok(());
        };
        self.inner
            .domain
            .tls_resolver()
            .publish(self.inner.tls.template()?, module.mod_id())
    }

    #[inline]
    pub(crate) fn into_module_handle(self) -> crate::image::ModuleHandle<Arch> {
        crate::image::ModuleHandle::from_shared(arc_unsize!(self.inner => dyn Module<Arch>))
    }

    #[inline]
    pub(crate) fn module_handle(&self) -> crate::image::ModuleHandle<Arch> {
        crate::image::ModuleHandle::from_shared(
            arc_unsize!(Arc::clone(&self.inner) => dyn Module<Arch>),
        )
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Deref
    for ElfCore<D, Arch, R, Tls>
{
    type Target = ElfModule<D, Arch, R, Tls>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> From<ElfCore<D, Arch, R, Tls>> for ModuleHandle<Arch>
{
    #[inline]
    fn from(core: ElfCore<D, Arch, R, Tls>) -> Self {
        core.into_module_handle()
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> From<&ElfCore<D, Arch, R, Tls>> for ModuleHandle<Arch>
{
    #[inline]
    fn from(core: &ElfCore<D, Arch, R, Tls>) -> Self {
        core.module_handle()
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Debug
    for ElfCore<D, Arch, R, Tls>
{
    /// Formats the ElfCore for debugging purposes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ElfCore")
            .field("path", &self.inner.search.path())
            .field("base", &format_args!("{}", self.segments().base()))
            .field("tls", &self.tls())
            .finish()
    }
}
