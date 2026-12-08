//! Observer traits and event payloads for load and relocation hooks.

mod event;
mod traits;

pub use crate::relocation::HandleResult;
pub use event::{
    AfterLoadEvent, BeforeLoadEvent, DynamicRelocatedEvent, LifecycleEvent, LifecycleHandlers,
    LinkerRelocationEvent, RelocationEvent, SymbolBindingEvent,
};
#[cfg(feature = "object")]
pub use event::{
    BeforeObjectLoadEvent, ObjectRelocatedEvent, SectionGroup, SectionGroups, SectionLayoutEvent,
    SectionLifetime,
};
pub use traits::{LinkerObserver, LoadObserver, RelocationObserver};
