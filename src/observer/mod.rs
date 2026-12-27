//! Observer traits and event payloads for load and relocation hooks.

mod event;
mod traits;

#[cfg(feature = "object")]
pub use crate::object::{SectionGroup, SectionGroups, SectionLifetime, SectionPlacement};
#[cfg(feature = "object")]
pub use event::RelocatedObject;
pub use event::{
    AfterLoadEvent, BeforeLoadEvent, LifecycleEvent, LifecycleHandlers, LoadHeaders,
    RelocatedEvent, RelocatedImage, RelocationEvent, SymbolBindingEvent,
};
pub use traits::{HandleResult, LoadObserver, RelocationObserver};
