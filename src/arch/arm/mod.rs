//! ARM architecture-specific ELF relocation and dynamic linking support.
//!
//! This module provides ARM specific implementations for ELF relocation,
//! dynamic linking, and procedure linkage table (PLT) handling.

// See aarch64/mod.rs for why these are gated on `target_arch`.
#[cfg(all(feature = "lazy-binding", target_arch = "arm"))]
mod lazy;
#[cfg(target_arch = "arm")]
mod tls;

#[cfg(all(feature = "lazy-binding", target_arch = "arm"))]
pub(crate) use lazy::dl_runtime_resolve;
#[cfg(target_arch = "arm")]
pub(crate) use tls::get_thread_pointer;

pub(crate) mod relocation;
pub use relocation::ArmArch;

#[cfg(feature = "object")]
mod object;
