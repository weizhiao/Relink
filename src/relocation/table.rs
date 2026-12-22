//! Dynamic relocation tables and symbol-independent relocation passes.
use crate::{
    ByteRepr, Result,
    elf::{ElfDynamicTag, ElfLayout, ElfRelEntry, ElfRelType, ElfRelr, ElfSectionType, ElfWord},
    error::{ParseDynamicError, RelocTableError},
    memory::{ImageMemory, ImageMemoryExt, MappedView, VmOffset},
    relocation::RelocationArch,
};
use alloc::vec::Vec;
use core::num::NonZeroUsize;

pub(crate) struct DynamicRelocation<Arch: RelocationArch> {
    relative: MappedView<ElfRelType<Arch>>,
    relr: MappedView<ElfRelr<Arch::Layout>>,
    dynamic: MappedView<ElfRelType<Arch>>,
    packed: Vec<ElfRelType<Arch>>,
    pub(crate) plt: MappedView<ElfRelType<Arch>>,
}

impl<Arch: RelocationArch> DynamicRelocation<Arch> {
    pub(crate) fn new(
        plt: Option<MappedView<ElfRelType<Arch>>>,
        dynamic: Option<MappedView<ElfRelType<Arch>>>,
        relr: Option<MappedView<ElfRelr<Arch::Layout>>>,
        packed: Vec<ElfRelType<Arch>>,
        rel_count: Option<NonZeroUsize>,
        plt_is_dynamic_tail: bool,
    ) -> Result<Self> {
        let plt = plt.unwrap_or_else(MappedView::empty);
        let dynamic = dynamic.unwrap_or_else(MappedView::empty);
        // Android packed RELA may include the counted prefix without a plain table.
        let count = if dynamic.is_empty() && !packed.is_empty() {
            0
        } else {
            rel_count.map_or(0, NonZeroUsize::get)
        };
        let tag = if Arch::Relocation::SECTION_TYPE == ElfSectionType::RELA {
            ElfDynamicTag::RELACOUNT
        } else {
            ElfDynamicTag::RELCOUNT
        };
        let (relative, mut dynamic) =
            dynamic
                .split_at(count)
                .ok_or_else(|| RelocTableError::CountOutOfRange {
                    tag,
                    count,
                    available: dynamic.len(),
                })?;

        if relative
            .first()
            .is_some_and(|r| r.r_type() != Arch::RELATIVE)
        {
            return Err(ParseDynamicError::malformed_table(
                tag,
                "relative prefix starts with a non-relative relocation",
            )
            .into());
        }

        // Some images include JMPREL at the end of the regular table.
        if plt_is_dynamic_tail {
            let len =
                dynamic
                    .len()
                    .checked_sub(plt.len())
                    .ok_or(RelocTableError::CountOutOfRange {
                        tag: ElfDynamicTag::JMPREL,
                        count: plt.len(),
                        available: dynamic.len(),
                    })?;
            dynamic = MappedView::from_slice(&dynamic.as_slice()[..len]);
        }

        Ok(Self {
            relative,
            relr: relr.unwrap_or_else(MappedView::empty),
            dynamic,
            packed,
            plt,
        })
    }

    pub(super) fn apply_relative(&self, memory: &impl ImageMemory) -> Result<()>
    where
        <Arch::Layout as ElfLayout>::Word: ByteRepr,
    {
        // Keep RELR ahead of ordinary entries when both encodings are present.
        relocate_relr::<Arch::Layout, _>(&self.relr, memory)?;
        relocate_relative::<Arch, _>(&self.relative, memory)
    }

    pub(super) fn has_other_relocations(&self) -> bool {
        !self.dynamic.is_empty() || !self.packed.is_empty() || !self.plt.is_empty()
    }

    pub(super) fn dynamic(&self) -> impl Iterator<Item = &ElfRelType<Arch>> {
        self.dynamic.iter().chain(&self.packed)
    }
}

/// Applies `R_*_RELATIVE` entries from a regular `REL`/`RELA` relocation table.
///
/// The input slice is expected to contain only relative relocations, such as the
/// prefix described by `DT_RELCOUNT`/`DT_RELACOUNT`. Entry types are only
/// checked in debug builds.
pub fn relocate_relative<Arch, Memory>(rel: &[ElfRelType<Arch>], memory: &Memory) -> Result<()>
where
    Arch: RelocationArch,
    Memory: ImageMemory,
    <Arch::Layout as ElfLayout>::Word: ByteRepr,
{
    for entry in rel {
        debug_assert_eq!(entry.r_type(), Arch::RELATIVE);
        Arch::apply_relative(entry, memory)?;
    }
    Ok(())
}

/// Applies `RELR` compact relative relocation entries.
pub fn relocate_relr<L, Memory>(relr: &[ElfRelr<L>], memory: &Memory) -> Result<()>
where
    L: ElfLayout,
    Memory: ImageMemory,
    L::Word: ByteRepr,
{
    let base = memory.base();
    let update_relative_word = |addr| unsafe {
        memory.update_value::<_>(addr, |word: L::Word| {
            L::Word::from_usize((base + VmOffset::new(word.to_usize())).get())
        })
    };

    let word_size = core::mem::size_of::<L::Relr>();
    let mut next_offset = 0usize;
    for entry in relr {
        let value = entry.value();

        if (value & 1) == 0 {
            next_offset = value.wrapping_add(word_size);
            update_relative_word(base + VmOffset::new(value))?;
            continue;
        }

        let mut bitmap = value >> 1;
        while bitmap != 0 {
            let offset = next_offset
                .wrapping_add((bitmap.trailing_zeros() as usize).wrapping_mul(word_size));
            update_relative_word(base + VmOffset::new(offset))?;
            bitmap &= bitmap - 1;
        }
        next_offset = next_offset.wrapping_add((<L::Relr as ElfWord>::BITS - 1) * word_size);
    }
    Ok(())
}
