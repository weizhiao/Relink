//! Target-specific relocation of ELF object files.
use super::{ObjectSections, PltGotSection};
use crate::{
    Error, RelocReason, Result,
    elf::{ElfLayout, ElfRelEntry, ElfRelType, ElfRelocationType, ElfWord, SymbolTableView},
    memory::{ImageMemory, ImageMemoryExt, VmAddr, VmOffset},
    relocation::RelocationArch,
};

/// Per-object state and relocation rules for a target ELF machine.
pub trait ObjectBackend<A: RelocationArch>: Default {
    /// Size in bytes of a generated PLT entry.
    const PLT_ENTRY_SIZE: usize = 0;

    /// Whether a relocation needs a GOT slot for its symbol.
    fn needs_got(_kind: ElfRelocationType) -> bool {
        false
    }
    /// Whether a relocation needs a PLT entry.
    fn needs_plt(_kind: ElfRelocationType) -> bool {
        false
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
    fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        place: VmAddr,
    ) -> Result<()>;
}

/// Bound symbols, target memory and reserved GOT/PLT slots for one object.
pub struct ObjectContext<'a, A: RelocationArch> {
    pub(crate) memory: &'a dyn ImageMemory,
    pub(crate) symbols: SymbolTableView<'a, A::Layout>,
    pub(crate) name: &'a [u8],
    pub(crate) slots: &'a PltGotSection,
}

impl<A: RelocationArch> ObjectContext<'_, A> {
    /// Memory covering this object's allocated sections.
    pub fn memory(&self) -> &dyn ImageMemory {
        self.memory
    }
    /// Bound address for an ELF symbol index.
    pub fn symbol_addr(&self, index: usize) -> VmAddr {
        self.symbols.object_symbol_addr(self.memory.base(), index)
    }
    /// Target address used for GOT-relative calculations.
    pub fn got_base(&self) -> VmAddr {
        self.slots.got_base
    }
    /// Initializes and returns the GOT slot reserved for this symbol.
    pub fn got(&self, index: usize) -> Result<VmAddr> {
        let &slot = self
            .slots
            .got
            .get(&index)
            .ok_or_else(|| crate::custom_error("no GOT slot for symbol"))?;
        type Word<A> = <<A as RelocationArch>::Layout as ElfLayout>::Word;
        let addr = self.slots.got_base + VmOffset::new(slot * size_of::<Word<A>>());
        let word = Word::<A>::from_usize(self.symbol_addr(index).get());
        unsafe { self.memory.write_value(addr, word)? };
        Ok(addr)
    }
    /// Returns the address of the reserved PLT entry for this symbol.
    pub fn plt(&self, index: usize) -> Result<VmAddr> {
        let &slot = self
            .slots
            .plt
            .get(&index)
            .ok_or_else(|| crate::custom_error("no PLT entry for symbol"))?;
        Ok(self.slots.plt_base + VmOffset::new(slot * A::ObjectBackend::PLT_ENTRY_SIZE))
    }
    /// Reports an unhandled relocation with its image and symbol.
    pub fn unsupported(&self, rel: &ElfRelType<A>) -> Error {
        self.reloc_error(rel, RelocReason::Unsupported)
    }
    /// Reports a value outside the range of the relocated field.
    pub fn overflow(&self, rel: &ElfRelType<A>) -> Error {
        self.reloc_error(rel, RelocReason::IntConversionOutOfRange)
    }
    pub(crate) fn reloc_error(&self, rel: &ElfRelType<A>, reason: RelocReason) -> Error {
        let name = (rel.r_symbol() != 0).then(|| self.symbols.entry(rel.r_symbol()).name());
        crate::relocate_context_error(self.name, A::rel_type_to_str(rel.r_type()), name, reason)
    }
}
