//! CUDA relocations target section-relative offsets, including in ET_EXEC.
use super::Cubin;
use crate::{
    AlignedBytes, MmapError, RelocReason, Result, ShdrError,
    elf::{Elf64Layout, ElfRel, ElfRelEntry, ElfRela, ElfSectionId, ElfSectionType},
    input::{ElfReaderExt, check_read_range},
    memory::VmAddr,
    relocate_context_error,
    segment::copy_sections,
};

const ABS64: u32 = 2;
const LO32: u32 = 0x38;
const HI32: u32 = 0x39;

impl Cubin<'_> {
    /// Copies sections and applies relocations for the GPU address `base`.
    ///
    /// The first [`mapping_layout().len`](Self::mapping_layout) bytes of `staging`
    /// are overwritten. The runtime owns the allocation and uploads the result.
    /// Keep the source unchanged between parsing and relocation.
    pub fn relocate(&self, base: VmAddr, staging: &mut [u8]) -> Result<()> {
        if !self.layout.is_aligned(base) || base.get().checked_add(self.layout.len).is_none() {
            return Err(MmapError::InvalidRange.into());
        }
        let image = staging
            .get_mut(..self.layout.len)
            .ok_or(MmapError::InvalidRange)?;
        let reader = self.reader();
        image.fill(0);
        copy_sections(reader, &self.copies, image)?;

        let headers = self.sections.headers();
        let mut scratch = AlignedBytes::default();
        for h in headers {
            if !matches!(h.section_type(), ElfSectionType::REL | ElfSectionType::RELA)
                || h.sh_size() == 0
            {
                continue;
            }
            let target = ElfSectionId::new(h.sh_info() as usize);
            let section = headers
                .get(target.index())
                .ok_or(ShdrError::malformed("invalid CUDA relocation target"))?;
            let Some(start) = self.section_offset(target) else {
                continue;
            };
            let dst = &mut image[start.get()..start.get() + section.sh_size()];
            if h.sh_link() as usize != self.symtab.index() {
                return Err(ShdrError::malformed("invalid CUDA relocation symbol table").into());
            }
            let offset = h.sh_offset();
            let len = h.sh_size();
            check_read_range(offset, len, reader.len())?;
            if h.section_type() == ElfSectionType::RELA {
                for r in reader.read_slice::<ElfRela<Elf64Layout>>(offset, len, &mut scratch)? {
                    self.patch(base, dst, r, Some(r.r_addend()))?;
                }
            } else {
                for r in reader.read_slice::<ElfRel<Elf64Layout>>(offset, len, &mut scratch)? {
                    self.patch(base, dst, r, None)?;
                }
            }
        }
        Ok(())
    }

    fn patch(
        &self,
        base: VmAddr,
        section: &mut [u8],
        r: &impl ElfRelEntry<Elf64Layout>,
        addend: Option<isize>,
    ) -> Result<()> {
        let kind = r.r_type().raw();
        let symbol = self.symbols.get(r.r_symbol());
        let error = |reason| {
            relocate_context_error(
                self.reader.file_name(),
                match kind {
                    ABS64 => "R_CUDA_64",
                    LO32 => "CUDA low 32 bits (0x38)",
                    HI32 => "CUDA high 32 bits (0x39)",
                    _ => "unknown CUDA relocation",
                },
                symbol.and_then(|s| self.name(s)),
                reason,
            )
        };
        if !matches!(kind, ABS64 | LO32 | HI32) {
            return Err(error(RelocReason::Unsupported));
        }
        let addr = symbol
            .and_then(|s| self.resolve(base, s))
            .ok_or_else(|| error(RelocReason::UnknownSymbol))?;
        let dst = section
            .get_mut(r.r_offset().get()..)
            .and_then(|p| p.first_chunk_mut::<8>())
            .ok_or(ShdrError::malformed(
                "CUDA relocation exceeds target section",
            ))?;
        let addend = match addend {
            Some(a) => a,
            None if kind == ABS64 => i64::from_le_bytes(*dst) as isize,
            // A split SASS immediate only carries half the address. Require a
            // zero placeholder for REL instead of guessing a full implicit addend.
            None if dst[4..] == [0; 4] => 0,
            None => return Err(error(RelocReason::Unsupported)),
        };
        let value = (addr.get() as u64)
            .wrapping_add_signed(addend as i64)
            .to_le_bytes();
        match kind {
            ABS64 => *dst = value,
            LO32 => dst[4..].copy_from_slice(&value[..4]),
            HI32 => dst[4..].copy_from_slice(&value[4..]),
            _ => unreachable!(),
        }
        Ok(())
    }
}
