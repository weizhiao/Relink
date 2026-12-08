//! Relocatable-object loading, layout, and export helpers.

mod backend;
pub(crate) mod layout;
mod link;
mod load;
mod section;
mod sections;
mod symbol;

pub use layout::SectionLifetime;
pub use layout::{ObjectSegmentView, SectionGroups};
pub(crate) use layout::{PltGotSection, SectionSegments};
pub(crate) use section::section_entries;
pub use sections::ObjectSections;
pub(crate) use symbol::ObjectSymbolTable;

pub use backend::{ObjectBackend, ObjectContext};
