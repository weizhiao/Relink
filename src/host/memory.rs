//! Address span of a native library, including gaps between load segments.
use crate::{
    MmapError, Result,
    elf::{ElfPhdr, ElfProgramType},
    memory::{ImageMemory, VmAddr, VmOffset},
};
use core::{ops::Range, ptr::NonNull};

pub(super) struct HostMemory {
    base: VmAddr,
    range: Range<VmAddr>,
}

impl HostMemory {
    pub(super) fn new(base: VmAddr, phdrs: &[ElfPhdr]) -> Result<Self> {
        let mut start = VmAddr::new(usize::MAX);
        let mut end = VmAddr::null();
        for header in phdrs {
            if header.program_type() == ElfProgramType::LOAD && header.p_memsz() != 0 {
                let addr = base + header.p_vaddr();
                let limit = addr
                    .checked_add(VmOffset::new(header.p_memsz()))
                    .ok_or(MmapError::InvalidMappedRegionRange)?;
                start = start.min(addr);
                end = end.max(limit);
            }
        }
        Ok(Self {
            base,
            range: start..end,
        })
    }
}

impl ImageMemory for HostMemory {
    fn base(&self) -> VmAddr {
        self.base
    }

    fn visit_ranges(&self, visit: &mut dyn FnMut(Range<VmAddr>)) {
        if !self.range.is_empty() {
            visit(self.range.clone());
        }
    }

    fn host_ptr_range(&self, addr: VmAddr, len: usize) -> Option<NonNull<u8>> {
        let end = addr.checked_add(VmOffset::new(len.max(1)))?;
        if addr < self.range.start || end > self.range.end {
            return None;
        }
        NonNull::new(addr.as_mut_ptr())
    }

    fn code_ptr(&self, addr: VmAddr) -> Option<NonNull<u8>> {
        self.host_ptr_range(addr, 1)
    }

    unsafe fn read_bytes(&self, addr: VmAddr, dst: &mut [u8]) -> Result<()> {
        if !dst.is_empty() {
            let src = self
                .host_ptr_range(addr, dst.len())
                .ok_or(MmapError::InvalidMappedRegionRange)?;
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), dst.len()) };
        }
        Ok(())
    }

    unsafe fn write_bytes(&self, addr: VmAddr, src: &[u8]) -> Result<()> {
        if !src.is_empty() {
            let dst = self
                .host_ptr_range(addr, src.len())
                .ok_or(MmapError::InvalidMappedRegionRange)?;
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_ptr(), src.len()) };
        }
        Ok(())
    }
}
