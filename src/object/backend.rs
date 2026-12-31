//! Target-specific relocation of ELF object files.
use super::{ObjectSections, RelocationSlots};
use crate::{
    Error, RelocReason, Result,
    elf::{ElfRelEntry, ElfRelType, ElfRelocationType, SymbolTableView},
    memory::{ImageMemory, VmAddr},
    relocation::RelocationArch,
};

/// Entries reserved for a symbol referenced by an object relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    /// No entry is needed.
    None,
    /// A global offset table entry.
    Got,
    /// A procedure linkage table entry.
    Plt,
    /// A PLT entry and its GOT slot.
    GotPlt,
}

/// Per-object state and relocation rules for a target ELF machine.
pub trait ObjectBackend<A: RelocationArch>: Default {
    /// Size in bytes of a generated PLT entry.
    const PLT_ENTRY_SIZE: usize = 0;

    /// Returns the slots to reserve before object layout.
    fn required_slots(_kind: ElfRelocationType) -> SlotKind {
        SlotKind::None
    }
    /// Collects information shared by relocations in this object.
    fn prepare(
        &mut self,
        _ctx: &ObjectContext<'_, A>,
        _sections: &ObjectSections<A::Layout>,
    ) -> Result<()> {
        Ok(())
    }
    /// Applies one relocation to the target image.
    ///
    /// # Safety
    /// The entry must belong to this object. `place` must be its exclusively
    /// writable target, readable and initialized for any implicit addend.
    unsafe fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        place: VmAddr,
    ) -> Result<()>;
}

impl<A: RelocationArch> ObjectBackend<A> for () {
    unsafe fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        _place: VmAddr,
    ) -> Result<()> {
        Err(ctx.unsupported(rel))
    }
}

/// Bound symbols, target memory and reserved GOT/PLT slots for one object.
pub struct ObjectContext<'a, A: RelocationArch> {
    pub(crate) memory: &'a dyn ImageMemory,
    pub(crate) symbols: SymbolTableView<'a, A::Layout>,
    pub(crate) name: &'a [u8],
    pub(crate) slots: &'a RelocationSlots,
}

impl<A: RelocationArch> ObjectContext<'_, A> {
    /// Memory covering this object's allocated sections.
    pub fn memory(&self) -> &dyn ImageMemory {
        self.memory
    }
    /// Returns the bound address, or the null address for symbol index zero.
    ///
    /// # Panics
    /// Panics if a nonzero index is outside the symbol table.
    pub fn symbol_addr(&self, index: usize) -> VmAddr {
        self.symbols.object_symbol_addr(self.memory.base(), index)
    }
    /// Target address used for GOT-relative calculations.
    pub fn got_base(&self) -> VmAddr {
        self.slots.got_base
    }
    /// Initializes and returns the GOT slot reserved for this symbol.
    pub fn got(&self, index: usize) -> Result<VmAddr> {
        self.slots.got::<A>(self.memory, index, self.symbols)
    }
    /// Returns the address of the reserved PLT entry for this symbol.
    pub fn plt(&self, index: usize) -> Result<VmAddr> {
        self.slots.plt::<A>(index)
    }
    /// Reports an unhandled relocation with its image and symbol.
    pub fn unsupported(&self, rel: &ElfRelType<A>) -> Error {
        self.reloc_error(rel, RelocReason::Unsupported)
    }
    /// Reports a value outside the range of the relocated field.
    pub fn overflow(&self, rel: &ElfRelType<A>) -> Error {
        self.reloc_error(rel, RelocReason::ValueOutOfRange)
    }
    pub(crate) fn reloc_error(&self, rel: &ElfRelType<A>, reason: RelocReason) -> Error {
        let name = (rel.r_symbol() != 0).then(|| self.symbols.entry(rel.r_symbol()).name());
        crate::relocate_context_error(self.name, A::rel_type_to_str(rel.r_type()), name, reason)
    }
}
