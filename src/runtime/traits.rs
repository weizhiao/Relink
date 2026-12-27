use crate::{
    MmapError, Result,
    arch::NativeArch,
    memory::{ImageMemory, VmAddr},
    relocation::RelocationArch,
    sync::Arc,
    tls::TlsIndex,
};
use core::marker::PhantomData;

/// Runtime context for executing code addresses owned by one mapped image.
pub struct CodeContext<'a, Arch: RelocationArch = NativeArch> {
    name: &'a [u8],
    memory: &'a dyn ImageMemory,
    _marker: PhantomData<fn() -> Arch>,
}

impl<Arch: RelocationArch> Clone for CodeContext<'_, Arch> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<Arch: RelocationArch> Copy for CodeContext<'_, Arch> {}

impl<'a, Arch: RelocationArch> CodeContext<'a, Arch> {
    #[inline]
    pub(crate) fn new(name: &'a [u8], memory: &'a dyn ImageMemory) -> Self {
        Self {
            name,
            memory,
            _marker: PhantomData,
        }
    }

    /// Returns the module identity used for diagnostics.
    #[inline]
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// Returns the load base used by this image.
    #[inline]
    pub fn base(&self) -> VmAddr {
        self.memory.base()
    }

    /// Translates an image VM address into a host-accessible pointer.
    #[inline]
    pub fn host_ptr(&self, addr: VmAddr) -> Result<core::ptr::NonNull<u8>> {
        self.memory
            .host_ptr_range(addr, 1)
            .ok_or(MmapError::HostPointerUnavailable.into())
    }

    /// Translates an image address for native instruction fetch.
    #[inline]
    pub fn code_ptr(&self, addr: VmAddr) -> Result<core::ptr::NonNull<u8>> {
        self.memory
            .code_ptr(addr)
            .ok_or(MmapError::HostPointerUnavailable.into())
    }
}

/// Executes code in the target runtime.
/// Implement this for remote, guest, or other non-native execution environments.
pub trait CodeExecutor<Arch: RelocationArch = NativeArch>: Send + Sync + 'static {
    /// Executes an initialization function.
    ///
    /// # Safety
    /// `function` must be a callable initializer for this image and startup ABI.
    unsafe fn call_init(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()>;

    /// Executes a finalization function.
    ///
    /// # Safety
    /// `function` must be a callable finalizer and its dependencies still live.
    unsafe fn call_fini(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()>;

    /// Executes an IFUNC resolver and returns the resolved implementation address.
    ///
    /// # Safety
    /// `resolver` must be a callable IFUNC resolver for the target ABI.
    unsafe fn resolve_ifunc(&self, ctx: CodeContext<'_, Arch>, resolver: VmAddr) -> Result<VmAddr>;

    /// Resolves a TLS address through the target runtime's `__tls_get_addr` entry point.
    ///
    /// # Safety
    /// `resolver` must implement the target TLS ABI. `index` must identify
    /// a valid offset in a registered module. The resolver may allocate
    /// the current thread's block on first access.
    unsafe fn resolve_tls(
        &self,
        ctx: CodeContext<'_, Arch>,
        resolver: VmAddr,
        index: TlsIndex,
    ) -> Result<VmAddr>;
}

impl<Arch, E> CodeExecutor<Arch> for Arc<E>
where
    Arch: RelocationArch,
    E: CodeExecutor<Arch> + ?Sized,
{
    #[inline]
    unsafe fn call_init(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()> {
        unsafe { (**self).call_init(ctx, function) }
    }

    #[inline]
    unsafe fn call_fini(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()> {
        unsafe { (**self).call_fini(ctx, function) }
    }

    #[inline]
    unsafe fn resolve_ifunc(&self, ctx: CodeContext<'_, Arch>, resolver: VmAddr) -> Result<VmAddr> {
        unsafe { (**self).resolve_ifunc(ctx, resolver) }
    }

    #[inline]
    unsafe fn resolve_tls(
        &self,
        ctx: CodeContext<'_, Arch>,
        resolver: VmAddr,
        index: TlsIndex,
    ) -> Result<VmAddr> {
        unsafe { (**self).resolve_tls(ctx, resolver, index) }
    }
}
