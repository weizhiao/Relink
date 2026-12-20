//! Shared core state for loaded ELF images.
//!
//! The types in this module back the public image wrappers exposed from
//! [`crate::image`]. They store metadata, runtime exports, mapped segments,
//! lifecycle handlers, TLS state, and dependency ownership.

mod defs;
mod handle;
mod loaded;

pub(crate) use defs::{CoreRuntime, CoreRuntimeModule};
pub use defs::{ElfModule, Symbol};
pub use handle::{ElfCore, ElfCoreRef};
pub use loaded::LoadedCore;
