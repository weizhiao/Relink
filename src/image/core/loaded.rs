use super::{ElfCore, Symbol};
use crate::{
    Result,
    arch::NativeArch,
    elf::ElfSymbol,
    image::{
        ExportTable, GlobalScope, LocalScope, Module, ModuleHandle, ModuleSearch, ModuleState,
        SymbolLookup, module::lookup_symbol,
    },
    memory::{HostRegion, ImageMemory, RegionAccess, VmAddr},
    relocation::{LookupOrder, RelocationArch, SymbolRegistry},
    sync::Arc,
    tls::{TlsModule, TlsResolver},
};
use core::{fmt::Debug, ops::Deref};

/// A relocated ELF module that retains its lookup scope.
/// Used for shared libraries, dynamic executables, and object files.
/// Dereferences to [`ElfCore`] for ELF metadata.
pub struct LoadedCore<
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: ElfCore<D, Arch, R, Tls>,
    scope: LocalScope<Arch>,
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
        Self::new(module.clone())
    }
}

impl<
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
> LoadedCore<D, Arch, R, Tls>
{
    /// Runs this module's initialization lifecycle at most once.
    ///
    /// This inherent method intentionally shadows the raw [`Module::initialize`]
    /// hook implemented by `LoadedCore` for dynamic dispatch.
    #[inline]
    pub fn initialize(&self) -> Result<()> {
        self.core.initialize()
    }

    /// Wraps an [`ElfCore`] into a [`LoadedCore`].
    ///
    /// # Safety
    ///
    /// The caller must ensure the ELF object has been properly relocated.
    #[inline]
    pub unsafe fn from_core(core: ElfCore<D, Arch, R, Tls>) -> Self {
        let domain = core.domain().id();
        LoadedCore {
            core,
            scope: LocalScope::empty(domain),
        }
    }

    /// Returns the relocation lookup scope retained by this module.
    #[inline]
    pub const fn scope(&self) -> &LocalScope<Arch> {
        &self.scope
    }

    /// Returns a mutable reference to the user-defined data.
    #[inline]
    pub fn user_data_mut(&mut self) -> Option<&mut D> {
        self.core.user_data_mut()
    }

    /// Looks up a function or variable by its exact exported name, without mangling.
    /// Returns `Ok(None)` when absent and an error when resolution fails.
    /// IFUNCs use the domain's executor. Names must not contain NUL bytes;
    /// this is not checked.
    ///
    /// # Safety
    /// `T` must match the symbol's type and calling convention.
    ///
    /// # Examples
    /// ```no_run
    /// # use elf_loader::{input::ElfBinary, image::Symbol, Loader, Relocator};
    /// # let config = Loader::new();
    /// # use elf_loader::{AddressSpaceId, Domain};
    /// # let domain = Domain::native(AddressSpaceId::PROCESS);
    /// # let mut loader = config.run(domain);
    /// # let raw = loader.load_dylib(ElfBinary::new("target/liba.so", &[])).unwrap();
    /// # let lib = Relocator::new().run(raw).relocate().unwrap();
    /// unsafe {
    ///     let awesome_function = lib.get::<unsafe extern "C" fn(f64) -> f64>("awesome_function").expect("symbol lookup failed").unwrap();
    ///     awesome_function(0.42);
    /// }
    /// ```
    ///
    /// A static variable may also be loaded and inspected:
    /// ```no_run
    /// # use elf_loader::{input::ElfBinary, image::Symbol, Loader, Relocator};
    /// # let config = Loader::new();
    /// # use elf_loader::{AddressSpaceId, Domain};
    /// # let domain = Domain::native(AddressSpaceId::PROCESS);
    /// # let mut loader = config.run(domain);
    /// # let raw = loader.load_dylib(ElfBinary::new("target/liba.so", &[])).unwrap();
    /// # let lib = Relocator::new().run(raw).relocate().unwrap();
    /// unsafe {
    ///     let awesome_variable = lib.get::<*mut f64>("awesome_variable").expect("symbol lookup failed").unwrap();
    ///     **awesome_variable = 42.0;
    /// };
    /// ```
    #[inline]
    pub unsafe fn get<'lib, T>(
        &'lib self,
        name: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'lib, T>>> {
        let addr = lookup_symbol(self, &mut SymbolLookup::new(name.as_ref()))?;
        Ok(addr.map(|addr| unsafe { Symbol::from_raw(addr.as_mut_ptr()) }))
    }

    /// Looks up a versioned symbol, using the domain's executor for IFUNCs.
    /// Names must not contain NUL bytes; this is not checked.
    /// Versions are bytes without a trailing NUL.
    ///
    /// # Safety
    /// Users of this API must specify the correct type of the function
    /// or variable loaded.
    ///
    /// # Examples
    /// ```no_run
    /// # use elf_loader::{Loader, Relocator, input::ElfFile};
    /// # let config = Loader::new();
    /// # use elf_loader::{AddressSpaceId, Domain};
    /// # let domain = Domain::native(AddressSpaceId::PROCESS);
    /// # let mut loader = config.run(domain);
    /// # let raw = loader.load_dylib(ElfFile::from_path("target/liba.so").unwrap()).unwrap();
    /// # let lib = Relocator::new().run(raw).relocate().unwrap();
    /// let symbol = unsafe { lib.get_version::<fn()>("function_name", "1.0").expect("symbol lookup failed").unwrap() };
    /// ```
    ///
    /// # Arguments
    /// * `name` - The name of the symbol to look up
    /// * `version` - The version of the symbol to look up
    ///
    /// # Returns
    /// * `Ok(Some(symbol))` - If the symbol is found
    /// * `Ok(None)` - If the symbol is not found
    /// * `Err(error)` - If symbol resolution fails
    #[cfg(feature = "version")]
    #[inline]
    pub unsafe fn get_version<'lib, T>(
        &'lib self,
        name: impl AsRef<[u8]>,
        version: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'lib, T>>> {
        let addr = lookup_symbol(
            self,
            &mut SymbolLookup::with_version(name.as_ref(), version.as_ref()),
        )?;
        Ok(addr.map(|addr| unsafe { Symbol::from_raw(addr.as_mut_ptr()) }))
    }

    /// Creates a [`LoadedCore`] from an [`ElfCore`] and its retained relocation lookup scope.
    ///
    /// # Safety
    /// The caller must ensure the ELF object has been properly relocated.
    #[inline]
    pub unsafe fn from_core_scope(core: ElfCore<D, Arch, R, Tls>, scope: LocalScope<Arch>) -> Self {
        core.set_lazy_lookup(&scope, None, None, LookupOrder::GlobalFirst);
        Self { core, scope }
    }

    pub(crate) unsafe fn from_relocated(
        core: ElfCore<D, Arch, R, Tls>,
        scope: LocalScope<Arch>,
        global: Option<&GlobalScope<Arch>>,
        symbols: Option<Arc<SymbolRegistry<Arch>>>,
        order: LookupOrder,
    ) -> Self {
        core.set_lazy_lookup(&scope, global, symbols.as_ref(), order);
        Self { core, scope }
    }

    #[inline]
    pub(crate) fn into_module_handle(self) -> ModuleHandle<Arch> {
        self.core.into_module_handle()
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
    fn name(&self) -> &[u8] {
        self.core.name()
    }

    #[inline]
    fn search(&self) -> Option<&ModuleSearch> {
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
        Module::state(&*self.core)
    }

    #[inline]
    fn initialize(&self) -> Result<()> {
        Module::initialize(&*self.core)
    }

    #[inline]
    fn finalize(&self) -> Result<()> {
        Module::finalize(&*self.core)
    }
}
