//! Lazy PLT binding support.
//!
//! The [`LazyBinder`] trait lets callers install target-specific lazy binding
//! entries. On supported hosts with `lazy-binding`, `NativeLazyBinder` provides
//! the same-process native binder used for ordinary host execution.

mod defs;
#[cfg(all(relink_native, feature = "lazy-binding"))]
mod native;
mod relocation;
mod runtime;
mod traits;

pub use defs::{LazyPlacement, LazySetup, LazyValues};
#[cfg(all(relink_native, feature = "lazy-binding"))]
pub use native::NativeLazyBinder;
#[cfg(all(relink_native, feature = "lazy-binding"))]
pub(crate) use native::dl_fixup;
pub(crate) use relocation::rebase_jump_slot;
pub use runtime::{LazyPltReloc, LazyRuntime};
pub use traits::LazyBinder;
