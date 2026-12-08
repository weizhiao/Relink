//! Xtensa ELF relocation support.

#[cfg(target_arch = "xtensa")]
mod tls;

#[cfg(target_arch = "xtensa")]
pub(crate) use tls::{
    HAS_THREAD_POINTER, get_thread_pointer, tlsdesc_resolver_dynamic, tlsdesc_resolver_static,
    tlsdesc_resolver_undefweak,
};

#[cfg(all(feature = "lazy-binding", target_arch = "xtensa"))]
mod lazy;
#[cfg(all(feature = "lazy-binding", target_arch = "xtensa"))]
pub(crate) use lazy::dl_runtime_resolve;

pub(crate) mod relocation;
pub use relocation::XtensaArch;

#[cfg(feature = "object")]
mod object;
