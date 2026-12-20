//! Observer traits and event payloads for load and relocation hooks.

mod event;
mod traits;

pub use event::{
    AfterLoadEvent, BeforeLoadEvent, DynamicRelocatedEvent, LifecycleEvent, LifecycleHandlers,
    LoadHeaders, RelocationEvent, SymbolBindingEvent,
};
#[cfg(feature = "object")]
pub use event::{
    ObjectRelocatedEvent, SectionGroup, SectionGroups, SectionLayoutEvent, SectionLifetime,
};
pub use traits::{HandleResult, LoadObserver, RelocationObserver};
