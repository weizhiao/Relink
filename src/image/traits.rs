use super::{ExportTable, ModuleSearch, ModuleState, Symbol};
use crate::{
    Result,
    arch::NativeArch,
    elf::{ElfSymbol, SymbolLookup},
    memory::{ImageMemory, VmAddr},
    relocation::RelocationArch,
    sync::Arc,
    tls::TlsModule,
};
use core::any::Any;

/// A loaded or synthetic module that supplies symbols for relocation.
///
/// Implementations retain their TLS runtime and expose their domain through
/// [`Self::state`], which scopes use to check compatibility. Only the owner
/// controls initialization and finalization. Keep the lease active while
/// using symbols from a linker snapshot.
///
/// ```compile_fail,E0599
/// fn premature_unload(scope: &elf_loader::image::ModuleScope) {
///     scope[0].finalize().unwrap();
/// }
/// ```
pub trait Module<Arch: RelocationArch = NativeArch>: Any + Send + Sync {
    /// Returns metadata used when this module initiates another load.
    /// Modules without a loaded path or dynamic search tags can return [`ModuleSearch::empty()`].
    fn search(&self) -> &ModuleSearch;

    /// Returns this module's runtime exports. The table must remain stable
    /// while borrowed, since relocation may retain it for the entire pass.
    fn exports(&self) -> &ExportTable<Arch::Layout>;

    /// Returns this module's runtime memory view.
    fn memory(&self) -> &dyn ImageMemory;

    /// Resolves one of this module's exported symbols to its runtime address.
    ///
    /// # Safety
    /// `symbol` must be a valid definition from this module. Its resolver, if
    /// any, must be safe to run at this stage of the module's lifecycle.
    unsafe fn resolve_symbol(&self, symbol: &ElfSymbol<Arch::Layout>) -> Result<VmAddr>;

    /// Returns the registration used for TLS relocation and current-thread lookup.
    /// The registration must belong to the domain in `state()`. Implementations
    /// must keep it and its runtime valid for all module uses;
    /// the returned metadata does not own or retain the registration.
    fn tls(&self) -> Option<&TlsModule> {
        None
    }

    /// Returns this module's identity, domain, and lifecycle state.
    /// All wrappers of the same module must return the same stable state address.
    fn state(&self) -> &ModuleState;
}

impl<Arch> dyn Module<Arch>
where
    Arch: RelocationArch,
{
    /// Downcasts this borrowed module to a concrete implementation.
    #[inline]
    pub fn downcast_ref<M>(&self) -> Option<&M>
    where
        M: Module<Arch> + 'static,
    {
        (self as &dyn Any).downcast_ref()
    }

    /// Returns whether two borrowed views refer to the same logical module.
    #[inline]
    pub fn ptr_eq(&self, other: &dyn Module<Arch>) -> bool {
        core::ptr::eq(self.state(), other.state())
    }

    /// Looks up an export by name, returning `Ok(None)` if absent.
    ///
    /// # Safety
    /// `name` must contain no NUL bytes. The module must be ready for lookup,
    /// including any IFUNC calls. `T` must satisfy [`Symbol::from_raw`].
    /// Use TLS addresses only on the resolving thread. Keep the module initialized
    /// while using copied pointers. For linker-managed modules, keep the owning
    /// context and a lease or pin alive.
    #[inline]
    pub unsafe fn get<T>(&self, name: impl AsRef<[u8]>) -> Result<Option<Symbol<'_, T>>> {
        unsafe { self.lookup(SymbolLookup::new(&name)) }
    }

    /// Returns [`Error::SymbolNotFound`](crate::Error::SymbolNotFound) for a missing export.
    ///
    /// # Safety
    /// See [`get`](#method.get).
    #[inline]
    pub unsafe fn require<T>(&self, name: impl AsRef<[u8]>) -> Result<Symbol<'_, T>> {
        let name = name.as_ref();
        unsafe { self.get(name) }?.ok_or_else(|| {
            crate::SymbolNotFound {
                module: self.search().name().into(),
                symbol: name.into(),
            }
            .into()
        })
    }

    /// Looks up an export by name and version, returning `Ok(None)` if absent.
    ///
    /// # Safety
    /// See [`get`](#method.get). Pass `version` without NUL bytes.
    #[cfg(feature = "version")]
    #[inline]
    pub unsafe fn get_version<T>(
        &self,
        name: impl AsRef<[u8]>,
        version: impl AsRef<[u8]>,
    ) -> Result<Option<Symbol<'_, T>>> {
        unsafe { self.lookup(SymbolLookup::with_version(&name, &version)) }
    }

    #[inline]
    unsafe fn lookup<T>(&self, mut lookup: SymbolLookup<'_>) -> Result<Option<Symbol<'_, T>>> {
        let Some(symbol) = self.exports().lookup_export(&mut lookup) else {
            return Ok(None);
        };
        // SAFETY: The export belongs to this module. The caller guarantees resolver safety and a matching `T`.
        let addr = unsafe { self.resolve_symbol(symbol)? };
        Ok(Some(unsafe { Symbol::from_raw(addr.as_mut_ptr()) }))
    }
}

impl<M, Arch> Module<Arch> for Arc<M>
where
    M: Module<Arch> + ?Sized + 'static,
    Arch: RelocationArch,
{
    #[inline]
    fn search(&self) -> &ModuleSearch {
        (**self).search()
    }

    #[inline]
    fn exports(&self) -> &ExportTable<Arch::Layout> {
        (**self).exports()
    }

    #[inline]
    fn memory(&self) -> &dyn ImageMemory {
        (**self).memory()
    }

    #[inline]
    unsafe fn resolve_symbol(&self, symbol: &ElfSymbol<Arch::Layout>) -> Result<VmAddr> {
        unsafe { (**self).resolve_symbol(symbol) }
    }

    #[inline]
    fn tls(&self) -> Option<&TlsModule> {
        (**self).tls()
    }

    #[inline]
    fn state(&self) -> &ModuleState {
        (**self).state()
    }
}
