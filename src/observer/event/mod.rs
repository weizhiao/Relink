mod lifecycle;
mod load;
#[cfg(feature = "object")]
mod object;
mod relocation;

#[cfg(feature = "object")]
pub use crate::object::layout::{SectionGroup, SectionGroups, SectionLifetime};
pub use lifecycle::{LifecycleEvent, LifecycleHandlers};
pub use load::{AfterLoadEvent, BeforeLoadEvent, LoadHeaders};
#[cfg(feature = "object")]
pub use object::{RelocatedObject, SectionLayoutEvent};
pub use relocation::{RelocatedEvent, RelocatedImage, RelocationEvent, SymbolBindingEvent};
