//! Relocatable-object loading, layout, and export helpers.

mod backend;
pub(crate) mod layout;
mod link;
mod load;
mod section;
mod sections;
mod slots;
mod symbol;

pub(crate) use layout::ObjectInit;
pub use layout::SectionLifetime;
pub use layout::{ObjectSegmentView, SectionGroups};
pub(crate) use section::section_entries;
pub use sections::ObjectSections;
pub(crate) use slots::RelocationSlots;
pub(crate) use symbol::ObjectSymbolTable;

pub use backend::{ObjectBackend, ObjectContext, SlotKind};
