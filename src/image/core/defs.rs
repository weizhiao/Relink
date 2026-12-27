use crate::{
    Result, TlsError,
    arch::NativeArch,
    elf::{ElfPhdr, ElfRelType, ElfSymbol, ElfSymbolType, SymbolEntry},
    image::{DynamicInfo, ExportTable, GlobalScope, LazyScope, Module, ModuleSearch, ModuleState},
    input::ModulePath,
    lazy::{LazySetup, LazyValues},
    logging,
    memory::{HostRegion, ImageMemory, MappedView, RegionAccess, VmAddr, VmOffset},
    observer::LifecycleHandlers,
    relocation::{LookupOrder, RelocationArch, SymbolRegistry, SymbolSearch},
    runtime::{CodeContext, Domain, DomainId},
    segment::ElfSegments,
    sync::{Arc, OnceCell, Weak},
    tls::{ImageTlsState, TLS_GET_ADDR_SYMBOL, TlsModule, TlsResolver},
};
use alloc::boxed::Box;
use core::{marker::PhantomData, ops::Deref, ptr::NonNull};

/// Stable runtime header shared by all [`ElfModule`] instantiations.
#[repr(C)]
pub(crate) struct CoreRuntime<Arch: RelocationArch = NativeArch> {
    /// Address of the enclosing module's allocation, fixed during construction.
    core: VmAddr,
    /// Immutable PLT metadata, independent of the selected binding mode.
    plt: Option<MappedView<ElfRelType<Arch>>>,
    /// Lazy-binding values and state retained for the module lifetime.
    lazy: OnceCell<LazyState<Arch>>,
    module: for<'a> unsafe fn(&'a Self) -> &'a dyn CoreRuntimeModule<Arch>,
}

impl<Arch: RelocationArch> CoreRuntime<Arch> {
    /// Creates the header inside its owner's `Arc::new_cyclic` closure.
    /// Store it in that owner and only access it after construction completes.
    pub(crate) fn new<D, R, Tls>(
        owner: &Weak<ElfModule<D, Arch, R, Tls>>,
        plt: Option<MappedView<ElfRelType<Arch>>>,
    ) -> Self
    where
        D: Send + Sync + 'static,
        R: RegionAccess,
        Tls: TlsResolver<Arch>,
    {
        Self {
            // Keep only the address so a unique module can still use Arc::get_mut.
            core: VmAddr::from_ptr(owner.as_ptr()),
            plt: plt.filter(|relocs| !relocs.is_empty()),
            lazy: OnceCell::new(),
            module: core_module::<D, Arch, R, Tls>,
        }
    }

    #[inline]
    pub(crate) fn plt(&self) -> Option<&MappedView<ElfRelType<Arch>>> {
        self.plt.as_ref()
    }

    #[inline]
    pub(crate) fn set_lazy(
        &self,
        setup: LazySetup,
        scope: LazyScope<Arch>,
        symbols: Option<&Arc<SymbolRegistry<Arch>>>,
        order: LookupOrder,
    ) {
        let state = LazyState {
            setup,
            scope,
            symbols: symbols.map(Arc::downgrade),
            order,
        };
        assert!(
            self.lazy.set(state).is_ok(),
            "lazy binding setup must be installed only once",
        );
    }

    #[inline]
    pub(crate) fn lazy_values(&self) -> Option<LazyValues> {
        self.lazy.get().map(|state| state.setup.values())
    }

    #[inline]
    pub(crate) fn module(&self) -> &dyn CoreRuntimeModule<Arch> {
        unsafe { (self.module)(self) }
    }
}

pub(crate) trait CoreRuntimeModule<Arch: RelocationArch>: Module<Arch> {
    fn lookup_symbol(&self, symbol: &SymbolEntry<'_, Arch::Layout>) -> Result<Option<VmAddr>>;
    fn initialize(&self) -> Result<()>;
    fn finalize(&self) -> Result<()>;
}

struct LazyState<Arch: RelocationArch> {
    setup: LazySetup,
    scope: LazyScope<Arch>,
    symbols: Option<Weak<SymbolRegistry<Arch>>>,
    order: LookupOrder,
}

#[inline]
unsafe fn elf_module<D, Arch, R, Tls>(runtime: &CoreRuntime<Arch>) -> &ElfModule<D, Arch, R, Tls>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    // SAFETY: The runtime is embedded in the initialized module whose address
    // and concrete type were captured together during Arc::new_cyclic.
    unsafe { &*runtime.core.as_ptr::<ElfModule<D, Arch, R, Tls>>() }
}

unsafe fn core_module<D, Arch, R, Tls>(runtime: &CoreRuntime<Arch>) -> &dyn CoreRuntimeModule<Arch>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    unsafe { elf_module::<D, Arch, R, Tls>(runtime) }
}

impl<D, Arch, R, Tls> CoreRuntimeModule<Arch> for ElfModule<D, Arch, R, Tls>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch>,
{
    fn lookup_symbol(&self, symbol: &SymbolEntry<'_, Arch::Layout>) -> Result<Option<VmAddr>> {
        if let Some(addr) = self.tls_entry_override(symbol.name()) {
            return Ok(Some(addr));
        }

        let Some(lazy) = self.runtime.lazy.get() else {
            return Ok(None);
        };
        let global = lazy.scope.upgrade_global();
        // Hold the namespace read lock until the selected provider is recorded
        // so release cannot detach it between lookup and binding.
        let global_guard = global.as_ref().map(GlobalScope::read);
        let Some(lookup) = lazy.scope.upgrade_local() else {
            return Ok(None);
        };
        let symbols = lazy.symbols.as_ref().and_then(Weak::upgrade);
        let search = SymbolSearch::new(self, symbols.as_deref(), self.symbolic());
        let Some(symdef) = search.find_lazy(symbol, &lookup, global_guard.as_deref(), lazy.order)
        else {
            return Ok(None);
        };
        let value = symdef.resolve(self)?;
        let effect = symdef.effect(self);
        let pin = effect.pin();
        self.state.record_binding(effect);
        if let (Some(symbols), Some(pin)) = (symbols.as_ref(), pin) {
            symbols.queue_pin(pin);
        }
        Ok(Some(value))
    }

    fn initialize(&self) -> Result<()> {
        self.state
            .initialize(|| self.run_initializers(&self.segments))
    }

    fn finalize(&self) -> Result<()> {
        self.state.finalize(|| {
            let Some(lifecycle) = self.lifecycle.get() else {
                return Ok(());
            };
            let finalizer = lifecycle.finalizer();
            let executor = self.domain.executor();
            // SAFETY: The relocation contract covers finalizers. They run
            // before the image and its dependencies are released.
            finalizer.run(self.name(), &self.segments, |ctx, addr| unsafe {
                executor.call_fini(ctx, addr)
            })
        })
    }
}

/// Shared allocation backing one loaded ELF module.
///
/// `ElfModule` is the concrete module type stored by [`ModuleHandle`](crate::image::ModuleHandle) for ELF
/// images managed by [`crate::LinkContext`]. Its fields remain private to
/// Relink, while its read-only methods expose ELF metadata and caller data
/// without another allocation or a capability wrapper.
pub struct ElfModule<
    D: Send + Sync + 'static = (),
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// Stable runtime state used by code paths that should not depend on this
    /// struct's generic layout. `Arc::new_cyclic` records the module's final address
    /// during construction, before the runtime is used or lazy bindings are prepared.
    pub(crate) runtime: CoreRuntime<Arch>,

    /// Lifecycle state shared by every handle for this module.
    pub(crate) state: ModuleState,

    /// Initialization and finalization behavior resolved during relocation.
    pub(crate) lifecycle: OnceCell<LifecycleHandlers>,

    /// Dependency search metadata.
    pub(crate) search: ModuleSearch,

    /// Runtime exports used for module symbol lookup.
    pub(crate) exports: ExportTable<Arch::Layout>,

    /// Dynamic metadata exclusively owned by this module.
    pub(crate) dynamic_info: Option<Box<DynamicInfo<Arch>>>,

    /// TLS runtime state for this loaded object.
    pub(crate) tls: ImageTlsState,

    /// Fixed runtime domain shared by every view of this module.
    pub(crate) domain: Domain<Arch, Tls>,

    /// Memory segments
    pub(crate) segments: ElfSegments<R>,

    /// User-defined data
    pub(crate) user_data: D,
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    ElfModule<D, Arch, R, Tls>
{
    /// Returns the runtime domain in which this ELF image's addresses are meaningful.
    #[inline]
    pub fn domain_id(&self) -> DomainId {
        self.state.domain_id()
    }

    /// Returns the ELF module name used for diagnostics.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.search.name()
    }

    /// Returns caller-owned data associated with this ELF module.
    #[inline]
    pub const fn user_data(&self) -> &D {
        &self.user_data
    }

    /// Returns the runtime entry address, or `None` for objects and images without an entry point.
    #[inline]
    pub fn entry(&self) -> Option<VmAddr> {
        self.dynamic_info.as_ref().and_then(|info| info.entry)
    }

    /// Returns the retained program headers, when available.
    #[inline]
    pub fn phdrs(&self) -> Option<&[ElfPhdr<Arch::Layout>]> {
        self.dynamic_info.as_ref().map(|info| info.phdrs.as_slice())
    }

    /// Returns the shared loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &ModulePath {
        self.search.path()
    }

    /// Returns the names recorded by `DT_NEEDED`.
    #[inline]
    pub fn needed_libs(&self) -> &[&[u8]] {
        self.dynamic_info
            .as_ref()
            .map_or(&[], |info| info.needed_libs.as_ref())
    }

    /// Returns the mapped segments owned by this ELF image.
    #[inline]
    pub(crate) const fn segments(&self) -> &ElfSegments<R> {
        &self.segments
    }

    /// Returns the `PT_GNU_EH_FRAME` header address, when present.
    #[inline]
    pub fn eh_frame_hdr(&self) -> Option<NonNull<u8>> {
        self.dynamic_info
            .as_ref()
            .and_then(|info| info.eh_frame_hdr)
    }

    pub(crate) fn run_initializers(&self, memory: &dyn ImageMemory) -> Result<()> {
        let initializer = self
            .lifecycle
            .get()
            .expect("lifecycle must be installed before initialization")
            .initializer();
        let executor = self.domain.executor();
        // SAFETY: The relocation contract covers these initializers even
        // when the linker defers their execution until after publication.
        initializer.run(self.name(), memory, |ctx, addr| unsafe {
            executor.call_init(ctx, addr)
        })
    }

    #[inline]
    pub(crate) fn set_lifecycle(&self, lifecycle: LifecycleHandlers) {
        assert!(
            self.lifecycle.set(lifecycle).is_ok(),
            "lifecycle must be set only once",
        );
    }

    #[inline]
    pub(crate) fn symbolic(&self) -> bool {
        self.dynamic_info.as_ref().is_some_and(|info| info.symbolic)
    }

    #[inline]
    pub(crate) fn retain_tls_descriptor(&self, state: Option<alloc::boxed::Box<dyn Send + Sync>>) {
        self.tls.retain_descriptor(state);
    }

    pub(crate) fn domain(&self) -> &Domain<Arch, Tls> {
        &self.domain
    }

    pub(crate) fn tls_resolver(&self) -> &Tls {
        self.domain.tls_resolver()
    }

    #[inline]
    pub(crate) fn tls_entry_override(&self, name: &[u8]) -> Option<VmAddr> {
        if !Tls::OVERRIDE_TLS_GET_ADDR {
            return None;
        }
        #[cfg(target_arch = "x86")]
        if Arch::SUPPORTS_NATIVE_RUNTIME && name == b"___tls_get_addr" {
            return crate::tls::i386_tls_entry(self.domain.id().tls_entry()?);
        }
        (name == TLS_GET_ADDR_SYMBOL).then(|| {
            self.domain
                .id()
                .tls_entry()
                .expect("TLS entry override requires a TLS-enabled domain")
        })
    }

    #[inline(never)]
    fn resolve_tls_symbol(&self, offset: usize) -> Result<VmAddr> {
        self.tls.module().ok_or(TlsError::MissingModule)?.resolve(
            self.domain.executor(),
            CodeContext::new(self.name(), &self.segments),
            offset,
        )
    }

    #[cold]
    #[inline(never)]
    pub(crate) unsafe fn resolve_ifunc(&self, resolver: VmAddr) -> Result<VmAddr> {
        unsafe {
            self.domain.executor().resolve_ifunc(
                CodeContext::<Arch>::new(self.search.name(), &self.segments),
                resolver,
            )
        }
    }
}

impl<D, Arch, R, Tls> Module<Arch> for ElfModule<D, Arch, R, Tls>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    R: RegionAccess,
    Tls: TlsResolver<Arch> + 'static,
{
    #[inline]
    fn search(&self) -> &ModuleSearch {
        &self.search
    }

    #[inline]
    fn exports(&self) -> &ExportTable<Arch::Layout> {
        &self.exports
    }

    #[inline]
    fn memory(&self) -> &dyn ImageMemory {
        &self.segments
    }

    #[inline]
    unsafe fn resolve_symbol(&self, symbol: &ElfSymbol<Arch::Layout>) -> Result<VmAddr> {
        if symbol.symbol_type() == ElfSymbolType::TLS {
            return self.resolve_tls_symbol(symbol.st_value());
        }
        let addr = if symbol.st_shndx().is_abs() {
            VmAddr::new(symbol.st_value())
        } else {
            self.segments.base() + VmOffset::new(symbol.st_value())
        };
        if symbol.symbol_type() == ElfSymbolType::GNU_IFUNC {
            unsafe { self.resolve_ifunc(addr) }
        } else {
            Ok(addr)
        }
    }

    #[inline]
    fn tls(&self) -> Option<&TlsModule> {
        self.tls.module()
    }

    #[inline]
    fn state(&self) -> &ModuleState {
        &self.state
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Drop
    for ElfModule<D, Arch, R, Tls>
{
    /// Executes finalization functions when the component is dropped
    fn drop(&mut self) {
        if let Err(err) = self.finalize() {
            logging::error!(
                "finalization lifecycle failed for {}: {err}",
                self.name().escape_ascii()
            );
        }
        self.tls.release();
    }
}

// Safety: mutable runtime state is synchronized by atomics or OnceCell. Raw
// mapped views are immutable metadata, and memory access is mediated by the
// Send + Sync RegionAccess implementation.
unsafe impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    Sync for ElfModule<D, Arch, R, Tls>
{
}

// Safety: see the Sync implementation above. Every owned field is Send, and
// mapped addresses are values interpreted only through RegionAccess.
unsafe impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    Send for ElfModule<D, Arch, R, Tls>
{
}

/// A typed symbol retrieved from a loaded ELF module.
///
/// `T` is a pointer, such as `*const u32` for a data symbol or
/// `unsafe extern "C" fn(i32) -> i32` for a function. Dereferencing the
/// handle yields the pointer itself. Only the handle borrows the module.
/// Keep the module initialized while using any pointer copied out of it.
#[derive(Debug, Clone)]
pub struct Symbol<'lib, T: 'lib> {
    /// Raw pointer to the symbol's memory location.
    ptr: *mut (),

    /// Phantom data to bind the symbol's lifetime to the source library.
    pd: PhantomData<&'lib T>,
}

impl<'lib, T> Deref for Symbol<'lib, T> {
    type Target = T;

    /// Accesses the underlying symbol as a reference to type `T`.
    ///
    /// This allows calling functions or accessing variables directly.
    fn deref(&self) -> &T {
        unsafe { &*(&self.ptr as *const *mut _ as *const T) }
    }
}

impl<'lib, T> Symbol<'lib, T> {
    /// Creates a symbol handle from a raw runtime address.
    ///
    /// # Safety
    /// The address must be a valid value of the pointer type `T` with the
    /// correct data layout or function signature and ABI. The representation
    /// must match a raw pointer. The size and alignment checks alone cannot
    /// verify this. The code or data must remain valid for `'lib`. Use TLS
    /// pointers only on the thread that resolved them.
    #[inline]
    pub unsafe fn from_raw(ptr: *mut ()) -> Self {
        const {
            assert!(
                size_of::<T>() == size_of::<*mut ()>(),
                "symbol type must be pointer-sized"
            );
            assert!(
                align_of::<T>() <= align_of::<*mut ()>(),
                "symbol type requires stricter alignment than a pointer"
            );
        }
        Self {
            ptr,
            pd: PhantomData,
        }
    }

    /// Returns the address without retaining the module or tracking its lifetime.
    pub fn into_raw(self) -> *const () {
        self.ptr
    }
}

// Safety: Symbol can be sent between threads if T can
unsafe impl<T: Send> Send for Symbol<'_, T> {}

// Safety: Symbol can be shared between threads if T can
unsafe impl<T: Sync> Sync for Symbol<'_, T> {}
