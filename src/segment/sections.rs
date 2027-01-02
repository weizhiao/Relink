//! Build one contiguous region from sections in caller-selected order.

use super::CopyRegion;
use crate::{
    MmapError, Result,
    elf::{ElfLayout, ElfSectionType, ElfShdr},
    input::ElfReader,
};
use alloc::vec::Vec;

/// Offsets are image-relative, copy destinations are relative to this region.
pub(crate) struct SectionLayout {
    start: usize,
    end: usize,
    pub(crate) copies: Vec<CopyRegion>,
}

impl SectionLayout {
    pub(crate) fn new(start: usize) -> Self {
        Self {
            start,
            end: start,
            copies: Vec::new(),
        }
    }

    /// Reserve space in a zeroed region and record any file-backed bytes.
    pub(crate) fn place<L: ElfLayout>(
        &mut self,
        header: &ElfShdr<L>,
        min_align: usize,
    ) -> Result<usize> {
        let align = header.sh_addralign().max(min_align);
        let offset = aligned(self.end, align)?;
        let len = header.sh_size();
        self.end = offset.checked_add(len).ok_or(MmapError::InvalidRange)?;
        if header.section_type() != ElfSectionType::NOBITS && len != 0 {
            self.copies.push(CopyRegion {
                file_offset: header.sh_offset(),
                segment_offset: offset - self.start,
                len,
            });
        }
        Ok(offset)
    }

    pub(crate) fn padded_len(&self, align: usize) -> Result<usize> {
        aligned(self.end - self.start, align)
    }
}

/// Copy file-backed sections into a zeroed segment. NOBITS and padding stay zero.
pub(crate) fn copy_sections(
    reader: &(impl ElfReader + ?Sized),
    copies: &[CopyRegion],
    dst: &mut [u8],
) -> Result<()> {
    for copy in copies {
        let start = copy.segment_offset;
        reader.read(&mut dst[start..start + copy.len], copy.file_offset)?;
    }
    Ok(())
}

#[inline]
fn aligned(value: usize, align: usize) -> Result<usize> {
    let mask = align - 1;
    Ok(value.checked_add(mask).ok_or(MmapError::InvalidRange)? & !mask)
}
