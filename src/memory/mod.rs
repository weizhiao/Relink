//! Virtual memory and mapped image abstractions.

mod defs;
mod host;
mod traits;

pub(crate) use defs::{MappedView, rounddown, roundup};
pub use defs::{VmAddr, VmOffset};
pub use host::HostRegion;
pub use traits::{ImageMemory, ImageMemoryExt, RegionAccess};
