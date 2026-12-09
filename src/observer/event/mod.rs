mod lifecycle;
mod linker;
mod load;
#[cfg(feature = "object")]
mod object;
mod relocation;

#[cfg(feature = "object")]
pub use crate::object::layout::{SectionGroup, SectionGroups, SectionLifetime};
pub use lifecycle::{LifecycleEvent, LifecycleHandlers};
pub use linker::LinkerRelocationEvent;
pub use load::{AfterLoadEvent, BeforeLoadEvent, LoadHeaders};
#[cfg(feature = "object")]
pub use object::{ObjectRelocatedEvent, SectionLayoutEvent};
pub use relocation::{DynamicRelocatedEvent, RelocationEvent, SymbolBindingEvent};
