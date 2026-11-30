//! Runtime execution abstractions for mapped images.

mod defs;
#[cfg(all(feature = "std", target_os = "linux", target_env = "gnu"))]
mod glibc;
mod native;
mod traits;

pub use defs::{AddressSpaceId, Domain, DomainId};
pub use native::{InitArgs, NativeCodeExecutor};
pub use traits::{CodeContext, CodeExecutor};
