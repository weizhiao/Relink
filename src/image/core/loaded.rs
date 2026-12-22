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

    /// Returns the relocation lookup scope retained by this module.
    #[inline]
    pub const fn scope(&self) -> &ModuleScope<Arch> {
        &self.scope
    }

    /// Returns a mutable reference to the user-defined data.
    #[inline]
    pub fn user_data_mut(&mut self) -> Option<&mut D> {
        self.core.user_data_mut()
    }

    /// Looks up an optional export. A missing name returns `Ok(None)`.
    /// Use [`Self::require`] for a symbol the caller needs.
    ///
    /// # Safety
    /// `T` must match the symbol's type and calling convention. Use TLS
    /// addresses only on the resolving thread while the module is alive.
    /// Names must not contain NUL bytes.
    ///
    /// ```no_run
    /// # fn inspect(lib: &elf_loader::image::LoadedCore) -> elf_loader::Result<()> {
    /// if let Some(counter) = unsafe { lib.get::<*const u32>("counter") }? {
    ///     let value = unsafe { **counter };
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
    /// let entry = unsafe { lib.require::<extern "C" fn()>("entry") }?;
    /// entry();
    /// # Ok(())
    /// # }
    /// ```
    pub unsafe fn require<T>(&self, name: impl AsRef<[u8]>) -> Result<Symbol<'_, T>> {
        unsafe { <dyn Module<Arch>>::require(self, name) }
    }

    /// Looks up an export by name and version, returning `Ok(None)` if absent.
    /// Pass the version without a trailing NUL.
    ///
    /// # Safety
    /// The requirements of [`Self::get`] apply.
    ///
    /// ```no_run
    /// # fn lookup(lib: &elf_loader::image::LoadedCore) -> elf_loader::Result<()> {
    /// let entry = unsafe { lib.get_version::<extern "C" fn()>("entry", "1.0") }?;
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
    fn resolve_symbol(&self, symbol: &ElfSymbol<Arch::Layout>) -> Result<VmAddr> {
        self.core.resolve_symbol(symbol)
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
