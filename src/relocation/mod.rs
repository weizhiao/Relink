//! Relocation, symbol lookup, and binding policy.
//!
//! Pass a raw image to [`Relocator::run`], configure its scopes, then call `relocate()`.
//! Supply host symbols through [`crate::image::SyntheticModule`] and customize
//! relocation through [`crate::observer::RelocationObserver`].

mod dynamic;
mod relocator;
mod run;
mod symbol;
mod table;
mod traits;

pub(crate) use dynamic::{DynamicRelocator, RelocOutcome};
pub(crate) use symbol::{BindingDeps, BindingEffect, SymbolRegistry, SymbolResolver, SymbolSearch};
pub(crate) use table::DynamicRelocation;
pub use table::{relocate_relative, relocate_relr};
pub use traits::RelocationArch;
pub(crate) use traits::{Relocatable, RelocateArgs};

pub use relocator::Relocator;
pub use run::RelocatorRun;
pub use traits::{BindingMode, LookupOrder};
