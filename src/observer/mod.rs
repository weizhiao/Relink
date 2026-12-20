//! Observer traits and event payloads for load and relocation hooks.

mod event;
mod traits;

pub use event::{
    AfterLoadEvent, BeforeLoadEvent, LifecycleEvent, LifecycleHandlers, LoadHeaders,
    RelocatedEvent, RelocatedImage, RelocationEvent, SymbolBindingEvent,
};
#[cfg(feature = "object")]
pub use event::{
    RelocatedObject, SectionGroup, SectionGroups, SectionLayoutEvent, SectionLifetime,
};
pub use traits::{HandleResult, LoadObserver, RelocationObserver};
