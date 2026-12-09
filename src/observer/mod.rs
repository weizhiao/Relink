//! Observer traits and event payloads for load and relocation hooks.

mod event;
mod traits;

pub use crate::relocation::HandleResult;
pub use event::{
    AfterLoadEvent, BeforeLoadEvent, DynamicRelocatedEvent, LifecycleEvent, LifecycleHandlers,
    LinkerRelocationEvent, LoadHeaders, RelocationEvent, SymbolBindingEvent,
};
#[cfg(feature = "object")]
pub use event::{
    ObjectRelocatedEvent, SectionGroup, SectionGroups, SectionLayoutEvent, SectionLifetime,
};
pub use traits::{LinkerObserver, LoadObserver, RelocationObserver};
