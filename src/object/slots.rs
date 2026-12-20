use super::{ObjectBackend, ObjectSections, SlotKind};
use crate::{
    AlignedBytes, ParseShdrError, Result,
    elf::{ElfLayout, ElfRelEntry, ElfSectionFlags, ElfSectionId, ElfShdr, ElfWord},
    input::{ElfReader, ElfReaderExt},
    memory::{ImageMemory, ImageMemoryExt, VmAddr, VmOffset},
    relocation::RelocationArch,
};
use hashbrown::HashMap;

/// GOT and PLT reservations indexed by the original ELF symbol index.
pub(crate) struct RelocationSlots {
    pub(super) got_base: VmAddr,
    plt_base: VmAddr,
    got: HashMap<usize, usize>,
    plt: HashMap<usize, usize>,
}

impl RelocationSlots {
    pub(super) fn reserve<Arch: RelocationArch>(
        shdrs: &[ElfShdr<Arch::Layout>],
        reader: &impl ElfReader,
    ) -> Result<Self> {
        let mut got = HashMap::new();
        let mut plt = HashMap::new();
        let mut scratch = AlignedBytes::default();
        for section in shdrs
            .iter()
            .filter(|s| s.section_type() == Arch::Relocation::SECTION_TYPE)
        {
            for rel in reader.read_slice::<Arch::Relocation>(
                section.sh_offset(),
                section.sh_size(),
                &mut scratch,
            )? {
                let kind = Arch::ObjectBackend::required_slots(rel.r_type());
                if matches!(kind, SlotKind::Got | SlotKind::GotPlt) {
                    let next = got.len();
                    got.entry(rel.r_symbol()).or_insert(next);
                }
                if matches!(kind, SlotKind::Plt | SlotKind::GotPlt) {
                    let next = plt.len();
                    plt.entry(rel.r_symbol()).or_insert(next);
                }
            }
        }
        Ok(Self {
            got,
            plt,
            got_base: VmAddr::null(),
            plt_base: VmAddr::null(),
        })
    }

    pub(super) fn create_sections<Arch: RelocationArch>(
        &self,
        sections: &mut ObjectSections<Arch::Layout>,
    ) -> Result<(Option<ElfSectionId>, Option<ElfSectionId>)> {
        let word_size = size_of::<<Arch::Layout as ElfLayout>::Word>();
        let got = add_slot_section(
            sections,
            ".relink.got",
            self.got.len(),
            word_size,
            word_size,
            ElfSectionFlags::WRITE,
        )?;
        let plt = add_slot_section(
            sections,
            ".relink.plt",
            self.plt.len(),
            Arch::ObjectBackend::PLT_ENTRY_SIZE,
            word_size,
            ElfSectionFlags::EXECINSTR,
        )?;
        Ok((got, plt))
    }

    pub(super) fn bind_sections<L: ElfLayout>(
        &mut self,
        sections: &ObjectSections<L>,
        got: Option<ElfSectionId>,
        plt: Option<ElfSectionId>,
    ) {
        let mapped_address = |id| {
            sections
                .mapped_section(id)
                .map(|section| VmAddr::new(section.sh_addr()))
        };
        if let Some(base) = got.and_then(mapped_address) {
            self.got_base = base;
        } else {
            self.got.clear();
            self.got_base = sections
                .find_section(".got")
                .and_then(mapped_address)
                .unwrap_or_else(VmAddr::null);
        }
        if let Some(base) = plt.and_then(mapped_address) {
            self.plt_base = base;
        } else {
            self.plt.clear();
        }
    }

    pub(super) fn got<A: RelocationArch>(
        &self,
        memory: &dyn ImageMemory,
        index: usize,
        symbols: crate::elf::SymbolTableView<'_, A::Layout>,
    ) -> Result<VmAddr> {
        let &slot = self
            .got
            .get(&index)
            .ok_or_else(|| crate::custom_error("no GOT slot for symbol"))?;
        type Word<A> = <<A as RelocationArch>::Layout as ElfLayout>::Word;
        let addr = self.got_base + VmOffset::new(slot * size_of::<Word<A>>());
        let value = symbols.object_symbol_addr(memory.base(), index);
        unsafe { memory.write_value(addr, Word::<A>::from_usize(value.get()))? };
        Ok(addr)
    }

    pub(super) fn plt<A: RelocationArch>(&self, index: usize) -> Result<VmAddr> {
        let &slot = self
            .plt
            .get(&index)
            .ok_or_else(|| crate::custom_error("no PLT entry for symbol"))?;
        Ok(self.plt_base + VmOffset::new(slot * A::ObjectBackend::PLT_ENTRY_SIZE))
    }
}

fn add_slot_section<L: ElfLayout>(
    sections: &mut ObjectSections<L>,
    name: &str,
    count: usize,
    entry_size: usize,
    alignment: usize,
    flags: ElfSectionFlags,
) -> Result<Option<ElfSectionId>> {
    if count == 0 {
        return Ok(None);
    }
    let size = count
        .checked_mul(entry_size)
        .filter(|&size| size != 0 && L::Word::from_usize(size).to_usize() == size)
        .ok_or_else(|| ParseShdrError::malformed("invalid relocation slot section size"))?;
    let header = ElfShdr::nobits(ElfSectionFlags::ALLOC | flags, size, alignment, entry_size);
    Ok(Some(sections.push_section(name, header)))
}
