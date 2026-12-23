//! Borrowed access to lazy binding runtime state and PLT relocations.

use crate::{
    ByteRepr, LazyBindingError, RelocationError, Result,
    elf::{ElfLayout, ElfRelEntry, ElfRelType, ElfWord, SymbolEntry},
    image::CoreRuntime,
    memory::{ImageMemory, ImageMemoryExt, VmAddr},
    relocation::RelocationArch,
};

/// Public facade over Relink's lazy binding runtime state.
///
/// This handle lets custom lazy binders inspect PLT relocation context and reuse
/// Relink's symbol lookup / jump-slot writeback without exposing the internal
/// core runtime layout. The handle borrows the module and cannot outlive it.
/// Retaining a raw context address does not extend the module lifetime.
pub struct LazyRuntime<'a, Arch: RelocationArch> {
    runtime: &'a CoreRuntime<Arch>,
}

impl<Arch: RelocationArch> core::fmt::Debug for LazyRuntime<'_, Arch> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LazyRuntime")
            .field("runtime", &(self.runtime as *const CoreRuntime<Arch>))
            .finish()
    }
}

impl<Arch: RelocationArch> Copy for LazyRuntime<'_, Arch> {}

impl<Arch: RelocationArch> Clone for LazyRuntime<'_, Arch> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, Arch: RelocationArch> LazyRuntime<'a, Arch> {
    #[inline]
    pub(crate) fn new(runtime: &'a CoreRuntime<Arch>) -> Self {
        Self { runtime }
    }

    /// Rebuilds a lazy runtime handle from a context entry passed to a resolver.
    ///
    /// # Safety
    ///
    /// `runtime` must be a value previously returned by [`Self::runtime`] for a
    /// live module with the same `Arch` type. The caller must keep that module
    /// alive and its runtime valid for the entire chosen lifetime `'a`.
    #[inline]
    pub unsafe fn from_runtime(runtime: VmAddr) -> Self {
        Self {
            runtime: unsafe { runtime.as_mut_ptr::<CoreRuntime<Arch>>().as_ref() }
                .expect("lazy resolver context entry must not be null"),
        }
    }

    #[inline]
    pub(super) fn core(&self) -> &CoreRuntime<Arch> {
        self.runtime
    }

    /// Returns the native resolver context entry for this runtime handle.
    #[inline]
    pub fn runtime(&self) -> VmAddr {
        VmAddr::from_ptr(self.runtime as *const CoreRuntime<Arch>)
    }

    /// Returns the mapped image memory owned by the module.
    #[inline]
    pub fn memory(&self) -> &dyn ImageMemory {
        self.core().module().memory()
    }

    /// Borrows a validated jump slot from this image's PLT.
    ///
    /// The index is relative to the full PLT relocation table. Entries of
    /// other types and entries without a symbol are rejected.
    pub fn jump_slot(&self, index: usize) -> Result<LazyPltReloc<'_, Arch>> {
        let rel = self
            .runtime
            .plt()
            .and_then(|plt| plt.as_slice().get(index))
            .ok_or(RelocationError::LazyBinding(
                LazyBindingError::IndexOutOfRange { index },
            ))?;
        if rel.r_type() != Arch::JUMP_SLOT || rel.r_symbol() == 0 {
            return Err(RelocationError::LazyBinding(LazyBindingError::InvalidJumpSlot).into());
        }
        let symbol = self
            .runtime
            .module()
            .exports()
            .elf_symbols()
            .view()
            .entry(rel.r_symbol());
        Ok(LazyPltReloc {
            runtime: *self,
            rel,
            symbol,
        })
    }

    /// Resolves the symbol, patches its jump slot and returns the address.
    pub fn resolve_default(&self, index: usize) -> Result<VmAddr>
    where
        <Arch::Layout as ElfLayout>::Word: ByteRepr,
    {
        let slot = self.jump_slot(index)?;
        let addr = slot.resolve()?;
        slot.write(addr)?;
        Ok(addr)
    }
}

/// One lazy PLT relocation and its referenced symbol.
pub struct LazyPltReloc<'a, Arch: RelocationArch> {
    runtime: LazyRuntime<'a, Arch>,
    rel: &'a ElfRelType<Arch>,
    symbol: SymbolEntry<'a, Arch::Layout>,
}

impl<'a, Arch: RelocationArch> LazyPltReloc<'a, Arch> {
    /// Returns the raw ELF relocation entry.
    #[inline]
    pub const fn relocation(&self) -> &'a ElfRelType<Arch> {
        self.rel
    }

    /// Returns the referenced symbol entry.
    #[inline]
    pub const fn symbol(&self) -> &SymbolEntry<'a, Arch::Layout> {
        &self.symbol
    }

    /// Resolves this slot's symbol and records its provider without patching the PLT.
    pub fn resolve(&self) -> Result<VmAddr> {
        self.runtime
            .core()
            .module()
            .lookup_symbol(&self.symbol)?
            .ok_or_else(|| {
                crate::relocate_context_error(
                    self.runtime.core().module().search().name(),
                    Arch::rel_type_to_str(self.rel.r_type()),
                    Some(self.symbol.name()),
                    crate::RelocReason::UnknownSymbol,
                )
            })
    }

    /// Patches this jump slot in its originating image.
    ///
    /// Lazy setup must be complete. For custom addresses the binder is
    /// responsible for keeping the target alive.
    pub fn write(&self, value: VmAddr) -> Result<()>
    where
        <Arch::Layout as ElfLayout>::Word: ByteRepr,
    {
        if self.runtime.core().lazy_values().is_none() {
            return Err(RelocationError::LazyBinding(LazyBindingError::Unsupported).into());
        }
        let memory = self.runtime.memory();
        let word = <Arch::Layout as ElfLayout>::Word::from_usize(value.get());
        let place = memory.base() + self.rel.r_offset();
        unsafe { memory.write_value(place, word) }
    }
}
