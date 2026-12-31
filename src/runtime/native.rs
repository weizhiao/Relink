use super::traits::{CodeContext, CodeExecutor};
use crate::{
    CodeError, MmapError, Result, memory::VmAddr, relocation::RelocationArch, tls::TlsIndex,
};
use core::{
    ffi::{c_char, c_int},
    ptr::NonNull,
};

#[cfg(all(windows, target_arch = "x86_64"))]
#[inline(always)]
unsafe fn call_native_no_args(ptr: NonNull<u8>) {
    let func: extern "sysv64" fn() = unsafe { core::mem::transmute(ptr.as_ptr() as usize) };
    func()
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[inline(always)]
unsafe fn resolve_native_tls(resolver: VmAddr, index: &TlsIndex) -> VmAddr {
    let func: extern "sysv64" fn(*const TlsIndex) -> *mut u8 =
        unsafe { core::mem::transmute(resolver.get()) };
    VmAddr::from_ptr(func(index))
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[inline(always)]
unsafe fn resolve_native_tls(resolver: VmAddr, index: &TlsIndex) -> VmAddr {
    let func: extern "C" fn(*const TlsIndex) -> *mut u8 =
        unsafe { core::mem::transmute(resolver.get()) };
    VmAddr::from_ptr(func(index))
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[inline(always)]
unsafe fn call_native_no_args(ptr: NonNull<u8>) {
    let func: extern "C" fn() = unsafe { core::mem::transmute(ptr.as_ptr() as usize) };
    func()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn resolve_native_ifunc(ptr: NonNull<u8>) -> Result<VmAddr> {
    let addr = ptr.as_ptr() as usize;
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let ifunc: extern "sysv64" fn() -> usize = unsafe { core::mem::transmute(addr) };
        Ok(VmAddr::new(ifunc()))
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let ifunc: extern "C" fn() -> usize = unsafe { core::mem::transmute(addr) };
        Ok(VmAddr::new(ifunc()))
    }
}

#[cfg(all(
    target_arch = "arm",
    any(target_os = "linux", target_os = "android"),
    any(feature = "std", feature = "use-syscall")
))]
#[inline(always)]
unsafe fn resolve_native_ifunc(ptr: NonNull<u8>) -> Result<VmAddr> {
    const AT_HWCAP: usize = 16;

    let hwcap = crate::os::getauxval(AT_HWCAP);
    let ifunc: extern "C" fn(usize) -> usize =
        unsafe { core::mem::transmute(ptr.as_ptr() as usize) };
    Ok(VmAddr::new(ifunc(hwcap)))
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android"),
    any(feature = "std", feature = "use-syscall")
))]
#[inline(always)]
unsafe fn resolve_native_ifunc(ptr: NonNull<u8>) -> Result<VmAddr> {
    const AT_HWCAP: usize = 16;
    const AT_HWCAP2: usize = 26;
    const AT_HWCAP3: usize = 29;
    const AT_HWCAP4: usize = 30;
    const IFUNC_ARG_HWCAP: usize = 1usize << 62;

    #[repr(C)]
    struct IfuncArg {
        size: usize,
        hwcap: usize,
        hwcap2: usize,
        hwcap3: usize,
        hwcap4: usize,
    }

    let hwcap = crate::os::getauxval(AT_HWCAP);
    let arg = IfuncArg {
        size: core::mem::size_of::<IfuncArg>(),
        hwcap,
        hwcap2: crate::os::getauxval(AT_HWCAP2),
        hwcap3: crate::os::getauxval(AT_HWCAP3),
        hwcap4: crate::os::getauxval(AT_HWCAP4),
    };
    let ifunc: extern "C" fn(usize, *const IfuncArg) -> usize =
        unsafe { core::mem::transmute(ptr.as_ptr() as usize) };
    Ok(VmAddr::new(ifunc(hwcap | IFUNC_ARG_HWCAP, &arg)))
}

#[cfg(all(
    any(target_arch = "riscv32", target_arch = "riscv64"),
    any(target_os = "linux", target_os = "android"),
    any(feature = "std", feature = "use-syscall")
))]
#[inline(always)]
unsafe fn resolve_native_ifunc(ptr: NonNull<u8>) -> Result<VmAddr> {
    const AT_HWCAP: usize = 16;

    let hwcap = crate::os::getauxval(AT_HWCAP) as u64;
    #[cfg(target_os = "android")]
    {
        let ifunc: extern "C" fn(u64, *mut core::ffi::c_void) -> usize =
            unsafe { core::mem::transmute(ptr.as_ptr()) };
        Ok(VmAddr::new(ifunc(hwcap, core::ptr::null_mut())))
    }
    #[cfg(target_os = "linux")]
    {
        let ifunc: extern "C" fn(u64, *mut core::ffi::c_void, *mut core::ffi::c_void) -> usize =
            unsafe { core::mem::transmute(ptr.as_ptr()) };
        Ok(VmAddr::new(ifunc(
            hwcap,
            riscv_hwprobe(),
            core::ptr::null_mut(),
        )))
    }
}

#[cfg(all(
    any(target_arch = "riscv32", target_arch = "riscv64"),
    target_os = "linux",
    any(feature = "std", feature = "use-syscall")
))]
#[inline(always)]
fn riscv_hwprobe() -> *mut core::ffi::c_void {
    let hwprobe: usize;
    unsafe {
        core::arch::asm!(
            ".weak __riscv_hwprobe",
            "la {hwprobe}, __riscv_hwprobe",
            hwprobe = out(reg) hwprobe,
            options(nostack)
        );
    }
    hwprobe as *mut core::ffi::c_void
}

#[cfg(all(
    target_arch = "loongarch64",
    any(target_os = "linux", target_os = "android"),
    any(feature = "std", feature = "use-syscall")
))]
#[inline(always)]
unsafe fn resolve_native_ifunc(ptr: NonNull<u8>) -> Result<VmAddr> {
    const AT_HWCAP: usize = 16;

    #[repr(C)]
    struct IfuncArg {
        size: usize,
        hwcap: usize,
    }

    let arg = IfuncArg {
        size: core::mem::size_of::<IfuncArg>(),
        hwcap: crate::os::getauxval(AT_HWCAP),
    };
    let ifunc: extern "C" fn(*const IfuncArg) -> usize =
        unsafe { core::mem::transmute(ptr.as_ptr() as usize) };
    Ok(VmAddr::new(ifunc(&arg)))
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    all(
        target_arch = "arm",
        any(target_os = "linux", target_os = "android"),
        any(feature = "std", feature = "use-syscall")
    ),
    all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android"),
        any(feature = "std", feature = "use-syscall")
    ),
    all(
        any(target_arch = "riscv32", target_arch = "riscv64"),
        any(target_os = "linux", target_os = "android"),
        any(feature = "std", feature = "use-syscall")
    ),
    all(
        target_arch = "loongarch64",
        any(target_os = "linux", target_os = "android"),
        any(feature = "std", feature = "use-syscall")
    ),
)))]
#[inline(always)]
unsafe fn resolve_native_ifunc(_: NonNull<u8>) -> Result<VmAddr> {
    Err(CodeError::IfuncUnsupported.into())
}

/// Process arguments supplied to a native ELF initializer.
#[derive(Clone, Copy, Debug)]
pub struct InitArgs {
    /// Number of arguments in `argv`, excluding the terminating null pointer.
    pub argc: c_int,
    /// Pointer to the null-terminated argument vector.
    pub argv: *const *const c_char,
    /// Pointer to the null-terminated environment vector.
    pub envp: *const *const c_char,
}

/// Code executor for images mapped into the current process.
///
/// Calls use target VM addresses directly, even when the host accesses
/// data through a different alias. This executor rejects calls for non-native
/// architectures. To run code in another address space, supply a custom
/// [`CodeExecutor`] even when the architecture matches.
///
/// With `std` on Linux/glibc, the default executor passes the host's argument
/// vector and current environment to initializers. Other defaults call them without arguments.
/// The glibc default panics if an initializer runs before Relink's startup hook.
#[derive(Clone, Copy, Debug)]
pub struct NativeCodeExecutor {
    init_args: Option<fn() -> InitArgs>,
}

impl Default for NativeCodeExecutor {
    fn default() -> Self {
        Self {
            #[cfg(all(feature = "std", target_os = "linux", target_env = "gnu"))]
            init_args: Some(super::glibc::init_args),
            #[cfg(not(all(feature = "std", target_os = "linux", target_env = "gnu")))]
            init_args: None,
        }
    }
}

impl NativeCodeExecutor {
    /// Supplies process arguments immediately before each native ELF initializer.
    /// This provider overrides the host default. Finalizers are called without arguments.
    ///
    /// # Safety
    /// The loaded initializers must support the three-argument startup ABI.
    /// The provider must return vectors and C strings valid for all accesses by
    /// the loaded code, including any retained pointers. Null vectors are allowed
    /// only when the initializers accept them.
    pub const unsafe fn with_init_args(provider: fn() -> InitArgs) -> Self {
        Self {
            init_args: Some(provider),
        }
    }

    #[inline]
    fn ensure_supported<Arch: RelocationArch>() -> Result<()> {
        if Arch::SUPPORTS_NATIVE_RUNTIME {
            Ok(())
        } else {
            Err(CodeError::NativeUnsupported.into())
        }
    }

    #[inline]
    fn code_ptr<Arch: RelocationArch>(
        ctx: CodeContext<'_, Arch>,
        addr: VmAddr,
    ) -> Result<NonNull<u8>> {
        Self::ensure_supported::<Arch>()?;
        if !ctx.contains_addr(addr) {
            return Err(MmapError::InvalidRange.into());
        }
        NonNull::new(addr.as_mut_ptr()).ok_or(MmapError::InvalidRange.into())
    }
}

impl<Arch: RelocationArch> CodeExecutor<Arch> for NativeCodeExecutor {
    #[inline]
    unsafe fn call_init(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()> {
        let ptr = Self::code_ptr(ctx, function)?;
        if let Some(provider) = self.init_args {
            let args = provider();
            #[cfg(all(windows, target_arch = "x86_64"))]
            type InitFn =
                unsafe extern "sysv64" fn(c_int, *const *const c_char, *const *const c_char);
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            type InitFn = unsafe extern "C" fn(c_int, *const *const c_char, *const *const c_char);
            let init: InitFn = unsafe { core::mem::transmute(ptr.as_ptr()) };
            unsafe { init(args.argc, args.argv, args.envp) };
        } else {
            unsafe { call_native_no_args(ptr) };
        }
        Ok(())
    }

    #[inline]
    unsafe fn call_fini(&self, ctx: CodeContext<'_, Arch>, function: VmAddr) -> Result<()> {
        let ptr = Self::code_ptr(ctx, function)?;
        unsafe { call_native_no_args(ptr) };
        Ok(())
    }

    #[inline]
    unsafe fn resolve_ifunc(&self, ctx: CodeContext<'_, Arch>, resolver: VmAddr) -> Result<VmAddr> {
        let ptr = Self::code_ptr(ctx, resolver)?;
        unsafe { resolve_native_ifunc(ptr) }
    }

    #[inline]
    unsafe fn resolve_tls(
        &self,
        _ctx: CodeContext<'_, Arch>,
        resolver: VmAddr,
        index: TlsIndex,
    ) -> Result<VmAddr> {
        Self::ensure_supported::<Arch>()?;
        Ok(unsafe { resolve_native_tls(resolver, &index) })
    }
}
