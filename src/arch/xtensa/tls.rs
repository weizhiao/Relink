use crate::tls::{DynamicArg, TlsIndex};

pub(crate) const HAS_THREAD_POINTER: bool = cfg!(target_feature = "threadptr");

#[cfg(target_feature = "threadptr")]
#[inline(always)]
pub(crate) unsafe fn get_thread_pointer() -> *mut u8 {
    let tp;
    unsafe { core::arch::asm!("rur.threadptr {tp}", tp = out(reg) tp, options(nostack, nomem)) };
    tp
}

#[cfg(not(target_feature = "threadptr"))]
pub(crate) unsafe fn get_thread_pointer() -> *mut u8 {
    panic!("this Xtensa core has no THREADPTR register")
}

// Xtensa calls the resolver with the literal argument in a normal argument
// register and uses the return value directly as the address of the TLS object.
pub(crate) extern "C" fn tlsdesc_resolver_static(offset: usize) -> usize {
    (unsafe { get_thread_pointer() } as usize).wrapping_add(offset)
}

pub(crate) extern "C" fn tlsdesc_resolver_undefweak(addend: usize) -> usize {
    addend
}

pub(crate) unsafe extern "C" fn tlsdesc_resolver_dynamic(arg: &DynamicArg) -> *mut u8 {
    let entry: unsafe extern "C" fn(*const TlsIndex) -> *mut u8 =
        unsafe { core::mem::transmute(arg.entry) };
    unsafe { entry(&arg.index) }
}
