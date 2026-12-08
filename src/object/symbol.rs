use super::{ObjectSections, section::section_ptr, section_entries};
use crate::elf::{
    ElfLayout, ElfSectionId, ElfSectionType, ElfStringTable, ElfSymbol, ElfWord, SymbolTableView,
};
use crate::memory::{ImageMemory, VmAddr};
use crate::{ParseShdrError, Result};
use core::ptr::NonNull;

/// Relocation workspace for relocatable-object symbols.
pub(crate) struct ObjectSymbolTable<'a, L: ElfLayout> {
    symbols: &'a mut [ElfSymbol<L>],
    strtab: ElfStringTable<'a>,
}

impl<'a, L: ElfLayout> ObjectSymbolTable<'a, L> {
    /// Borrows distinct symbol and string sections from an object being relocated.
    ///
    /// # Safety
    /// The caller must own the relocation pass and have exclusive access to the
    /// symbol entries while binding them.
    pub(crate) unsafe fn from_sections(
        id: ElfSectionId,
        sections: &ObjectSections<L>,
        memory: &'a impl ImageMemory,
    ) -> Result<Self> {
        let (mut symbols, strtab) = Self::locate(id, sections, memory)?;
        Ok(Self {
            symbols: unsafe { symbols.as_mut() },
            strtab,
        })
    }

    pub(crate) fn locate(
        id: ElfSectionId,
        sections: &ObjectSections<L>,
        memory: &'a impl ImageMemory,
    ) -> Result<(NonNull<[ElfSymbol<L>]>, ElfStringTable<'a>)> {
        let header = sections.section(id);
        let strings = ElfSectionId::new(header.sh_link() as usize);
        if !sections.section_is_mapped(id)
            || !sections.section_is_mapped(strings)
            || sections.section(strings).section_type() != ElfSectionType::STRTAB
        {
            return Err(ParseShdrError::malformed(
                "object symbol table requires a mapped string table",
            )
            .into());
        }
        let strtab = ElfStringTable::new(section_entries(memory, sections.section(strings))?);
        Ok((section_ptr(memory, header)?, strtab))
    }

    #[inline]
    pub(crate) fn view(&self) -> SymbolTableView<'_, L> {
        SymbolTableView {
            symbols: self.symbols,
            strtab: &self.strtab,
            #[cfg(feature = "version")]
            version: None,
        }
    }

    #[inline]
    pub(crate) fn symbols(&self) -> &[ElfSymbol<L>] {
        self.symbols
    }

    #[inline]
    pub(crate) fn symbols_mut(&mut self) -> &mut [ElfSymbol<L>] {
        self.symbols
    }
}

impl<L: ElfLayout> SymbolTableView<'_, L> {
    pub(crate) fn object_symbol_addr(&self, base: VmAddr, index: usize) -> VmAddr {
        if index == 0 {
            return VmAddr::null();
        }
        let symbol = self
            .get_raw(index)
            .expect("relocation symbol index is out of bounds");
        if symbol.st_shndx().is_abs() {
            return VmAddr::new(symbol.st_value());
        }
        VmAddr::new(L::Word::from_usize(base.get().wrapping_add(symbol.st_value())).to_usize())
    }
}
