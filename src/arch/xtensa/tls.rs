use crate::arch::TlsDescResolvers;
use crate::tls::{DynamicArg, TlsIndex};

pub(super) const RESOLVERS: TlsDescResolvers = TlsDescResolvers {
    #[cfg(not(target_feature = "threadptr"))]
    static_resolver: None,
    #[cfg(target_feature = "threadptr")]
    static_resolver: Some(static_resolver as *const ()),
    dynamic_resolver: dynamic_resolver as *const (),
    undefweak_resolver: undefweak_resolver as *const (),
};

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
#[cfg(target_feature = "threadptr")]
extern "C" fn static_resolver(offset: usize) -> usize {
    (unsafe { get_thread_pointer() } as usize).wrapping_add(offset)
}

extern "C" fn undefweak_resolver(addend: usize) -> usize {
    addend
}

unsafe extern "C" fn dynamic_resolver(arg: &DynamicArg) -> *mut u8 {
    let entry: unsafe extern "C" fn(*const TlsIndex) -> *mut u8 =
        unsafe { core::mem::transmute(arg.entry) };
    unsafe { entry(&arg.index) }
}
