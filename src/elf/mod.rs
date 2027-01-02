//! ELF (Executable and Linkable Format) parsing and data structures.
//!
//! This module provides a collection of types and utilities for working with
//! the ELF format as defined in the System V ABI. It includes support for headers,
//! program headers, section headers, dynamic sections, and symbol tables.

use crate::ByteRepr;

/// ELF ABI constants.
pub mod abi;
mod dynamic;
mod ehdr;
mod hash;
mod layout;
mod lifecycle;
mod note;
mod phdr;
pub mod raw;
mod rel;
mod shdr;
mod symbol;
#[cfg_attr(not(feature = "version"), allow(dead_code))]
pub(crate) mod version;
pub mod write;

// Internal module re-exports for use within the crate
pub(crate) use dynamic::{ElfDynamic, ElfDynamicHashTab, LifecycleSpec, parse_dynamic_entries};
pub(crate) use note::find_note;
pub(crate) use phdr::{ElfPhdrs, has_dynamic_phdr, parse_interp};
pub(crate) use symbol::{ElfStringTable, SymbolTable, SymbolTableView};

// Public API exports
pub use dynamic::{ElfDyn, ElfDynamicTag};
/// Core ELF data types for program headers, relocations, and symbols.
pub use ehdr::{ElfClass, ElfFileType, ElfHeader, ElfMachine, ElfTarget};
#[cfg(relink_host)]
pub(crate) use hash::ElfGnuHeader;
pub(crate) use hash::HashTable;
pub use layout::{Elf32Layout, Elf64Layout, ElfDataEncoding, ElfLayout, NativeElfLayout};
pub use lifecycle::Lifecycle;
pub use note::{ElfNhdr, ElfNote, ElfNoteType, ElfNotes};
pub use phdr::{ElfPhdr, ElfProgramFlags, ElfProgramType};
pub use raw::{Elf32Sym, ElfWord};
pub use rel::{ElfRel, ElfRelEntry, ElfRelType, ElfRela, ElfRelocationType, ElfRelr};
pub use shdr::{ElfSection, ElfSectionFlags, ElfSectionId, ElfSectionType, ElfShdr, SectionTable};
pub use symbol::{
    ElfSectionIndex, ElfSymbol, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility, SymbolEntry,
    SymbolLookup,
};

unsafe impl ByteRepr for note::ElfNhdr {}

// SAFETY: each wrapper is transparent over a ByteRepr record selected by L.
unsafe impl<L: layout::ElfLayout> ByteRepr for dynamic::ElfDyn<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for phdr::ElfPhdr<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for shdr::ElfShdr<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for symbol::ElfSymbol<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for rel::ElfRelr<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for rel::ElfRela<L> {}
unsafe impl<L: layout::ElfLayout> ByteRepr for rel::ElfRel<L> {}
