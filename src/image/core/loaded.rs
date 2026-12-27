use super::{CoreRuntimeModule, ElfCore, Symbol};
use crate::{
    Result,
    arch::NativeArch,
    elf::ElfSymbol,
    image::{ExportTable, Module, ModuleHandle, ModuleScope, ModuleSearch, ModuleState},
    logging,
    memory::{HostRegion, ImageMemory, RegionAccess, VmAddr},
    relocation::{BindingDeps, RelocationArch},
    sync::{Arc, arc_unsize},
    tls::{TlsModule, TlsResolver},
};
use core::{fmt::Debug, ops::Deref};

/// A relocated ELF module that retains its lookup scope.
///
/// [`crate::Relocator`] runs constructors before returning the module. The last
/// owner of the underlying ELF runs its finalizers on drop and logs any errors.
/// Dereferences to [`ElfCore`] for ELF metadata. Converting to a [`ModuleHandle`]
/// retains both the image and its local scope.
pub struct LoadedCore<
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: ElfCore<D, Arch, R, Tls>,
    scope: ModuleScope<Arch>,
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> Debug for LoadedCore<D, Arch, R, Tls>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoadedCore")
            .field("name", &self.core.name())
            .field("base", &format_args!("{}", self.core.segments().base()))
            .field("scope", &self.scope)
            .finish()
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Clone
    for LoadedCore<D, Arch, R, Tls>
{
    /// Clones the [`LoadedCore`], incrementing the reference count of its core and retained scope.
    fn clone(&self) -> Self {
        LoadedCore {
            core: self.core.clone(),
            scope: self.scope.clone(),
        }
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> From<LoadedCore<D, Arch, R, Tls>> for ModuleHandle<Arch>
{
    #[inline]
    fn from(module: LoadedCore<D, Arch, R, Tls>) -> Self {
        Self::new(module)
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> From<&LoadedCore<D, Arch, R, Tls>> for ModuleHandle<Arch>
{
    #[inline]
    fn from(module: &LoadedCore<D, Arch, R, Tls>) -> Self {
        module.clone().into()
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> LoadedCore<D, Arch, R, Tls>
{
    #[inline]
    pub(crate) fn new(
        core: ElfCore<D, Arch, R, Tls>,
        scope: ModuleScope<Arch>,
        bindings: BindingDeps,
    ) -> Self {
        core.state().install_bindings(bindings);
        logging::info!("Relocation completed for {}", core.name().escape_ascii());
        Self { core, scope }
    }

    /// Returns the full local lookup scope retained by this module.
    #[inline]
    pub const fn scope(&self) -> &ModuleScope<Arch> {
        &self.scope
    }

    /// Returns mutable user data only if the core has no other strong or weak references.
    #[inline]
    pub fn user_data_mut(&mut self) -> Option<&mut D> {
        self.core.user_data_mut()
    }

    /// Looks up an export by name, returning `Ok(None)` if absent.
    ///
    /// # Safety
    /// `T` must match the export as required by [`Symbol::from_raw`]. Pass `name`
    /// without NUL bytes. The module must be ready for lookup, including any
    /// IFUNC calls. Keep it initialized while using copied pointers. Use TLS
    /// addresses only on the resolving thread.
    ///
    /// ```no_run
    /// # fn inspect(lib: &elf_loader::image::LoadedCore) -> elf_loader::Result<()> {
    /// // SAFETY: If exported, `counter` is an initialized, read-only uint32_t.
    /// unsafe {
    ///     if let Some(counter) = lib.get::<*const u32>("counter")? {
    ///         let value = **counter;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    pub unsafe fn get<'lib, T>(
        &'lib self,
        name: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'lib, T>>> {
        unsafe { <dyn Module<Arch>>::get(self, name) }
    }

    /// Looks up a required export and reports its name if missing.
    ///
    /// # Safety
    /// The requirements of [`Self::get`] apply.
    ///
    /// ```no_run
    /// # fn run(lib: &elf_loader::image::LoadedCore) -> elf_loader::Result<()> {
    /// // SAFETY: The library exports `void entry(void)` with the C ABI.
    /// unsafe {
    ///     let entry = lib.require::<unsafe extern "C" fn()>("entry")?;
    ///     entry();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub unsafe fn require<T>(&self, name: impl AsRef<[u8]>) -> Result<Symbol<'_, T>> {
        unsafe { <dyn Module<Arch>>::require(self, name) }
    }

    /// Looks up an export by name and version, returning `Ok(None)` if absent.
    ///
    /// # Safety
    /// The requirements of [`Self::get`] apply. Pass `version` without NUL bytes.
    ///
    /// ```no_run
    /// # fn lookup(lib: &elf_loader::image::LoadedCore) -> elf_loader::Result<()> {
    /// // SAFETY: Version 1.0 of `entry` has the C signature `void entry(void)`.
    /// let entry = unsafe { lib.get_version::<unsafe extern "C" fn()>("entry", "1.0") }?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "version")]
    #[inline]
    pub unsafe fn get_version<'lib, T>(
        &'lib self,
        name: impl AsRef<[u8]>,
        version: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'lib, T>>> {
        unsafe { <dyn Module<Arch>>::get_version(self, name, version) }
    }

    #[inline]
    pub(crate) fn into_linker_parts(
        self,
    ) -> (Arc<dyn CoreRuntimeModule<Arch>>, Option<ModuleScope<Arch>>) {
        let scope = self
            .core
            .runtime
            .lazy_values()
            .is_some()
            .then_some(self.scope);
        (
            arc_unsize!(self.core.inner => dyn CoreRuntimeModule<Arch>),
            scope,
        )
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Deref
    for LoadedCore<D, Arch, R, Tls>
{
    type Target = ElfCore<D, Arch, R, Tls>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl<D, Arch, R, Tls> Module<Arch> for LoadedCore<D, Arch, R, Tls>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
{
    #[inline]
    fn search(&self) -> &ModuleSearch {
        self.core.search()
    }

    #[inline]
    fn exports(&self) -> &ExportTable<Arch::Layout> {
        self.core.exports()
    }

    #[inline]
    fn memory(&self) -> &dyn ImageMemory {
        self.core.segments()
    }

    #[inline]
    unsafe fn resolve_symbol(&self, symbol: &ElfSymbol<Arch::Layout>) -> Result<VmAddr> {
        unsafe { self.core.resolve_symbol(symbol) }
    }

    #[inline]
    fn tls(&self) -> Option<&TlsModule> {
        self.core.tls()
    }

    #[inline]
    fn state(&self) -> &ModuleState {
        self.core.state()
    }
}
