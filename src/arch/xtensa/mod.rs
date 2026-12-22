//! Xtensa ELF relocation support.

#[cfg(target_arch = "xtensa")]
mod tls;

#[cfg(target_arch = "xtensa")]
pub(crate) use tls::get_thread_pointer;

#[cfg(all(feature = "lazy-binding", target_arch = "xtensa"))]
mod lazy;
#[cfg(all(feature = "lazy-binding", target_arch = "xtensa"))]
pub(crate) use lazy::dl_runtime_resolve;

pub(crate) mod relocation;
pub use relocation::XtensaArch;

#[cfg(feature = "object")]
mod object;
