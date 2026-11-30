//! Startup arguments supplied by the native glibc loader.
use super::InitArgs;
use core::{
    ffi::{c_char, c_int},
    ptr,
    sync::atomic::{AtomicI32, AtomicPtr, Ordering},
};

static ARGC: AtomicI32 = AtomicI32::new(0);
static ARGV: AtomicPtr<*const c_char> = AtomicPtr::new(ptr::null_mut());

// glibc calls .init_array entries with (argc, argv, envp), including on dlopen.
#[used]
#[unsafe(link_section = ".init_array.00101")]
static CAPTURE_ARGS: extern "C" fn(c_int, *const *const c_char, *const *const c_char) =
    capture_args;

extern "C" fn capture_args(argc: c_int, argv: *const *const c_char, _: *const *const c_char) {
    ARGC.store(argc, Ordering::Relaxed);
    ARGV.store(argv.cast_mut(), Ordering::Release);
}

pub(super) fn init_args() -> InitArgs {
    let argv = ARGV.load(Ordering::Acquire);
    assert!(
        !argv.is_null(),
        "Relink has not yet captured glibc startup arguments"
    );
    unsafe extern "C" {
        static mut __environ: *mut *const c_char;
    }
    // libc can replace the environment vector after startup.
    let envp = unsafe { AtomicPtr::from_ptr(&raw mut __environ) }.load(Ordering::Acquire);
    InitArgs {
        argc: ARGC.load(Ordering::Relaxed),
        argv,
        envp,
    }
}
