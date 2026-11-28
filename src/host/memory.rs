use super::native::NativeLibrary;
use crate::{
    MmapError, Result,
    elf::{ElfPhdr, ElfProgramType},
    memory::{ImageMemory, VmAddr, VmOffset},
    sync::Arc,
};
use alloc::vec::Vec;
use core::{ops::Range, ptr::NonNull};

pub(super) struct HostMemory {
    _library: Arc<NativeLibrary>,
    base: VmAddr,
    ranges: Vec<Range<VmAddr>>,
}

impl HostMemory {
    pub(super) fn new(library: Arc<NativeLibrary>, headers: &[ElfPhdr]) -> Result<Self> {
        let base = library.load_bias()?;
        let mut ranges: Vec<Range<VmAddr>> = Vec::new();
        // ELF orders PT_LOAD by virtual address. Merge contiguous coverage and keep holes.
        for header in headers {
            if header.program_type() != ElfProgramType::LOAD || header.p_memsz() == 0 {
                continue;
            }
            let start = base + header.p_vaddr();
            let end = start
                .checked_add(VmOffset::new(header.p_memsz()))
                .ok_or(MmapError::InvalidMappedRegionRange)?;
            if let Some(previous) = ranges.last_mut()
                && start <= previous.end
            {
                previous.end = previous.end.max(end);
            } else {
                ranges.push(start..end);
            }
        }
        Ok(Self {
            _library: library,
            base,
            ranges,
        })
    }
}

impl ImageMemory for HostMemory {
    fn base(&self) -> VmAddr {
        self.base
    }

    fn visit_ranges(&self, visit: &mut dyn FnMut(Range<VmAddr>)) {
        self.ranges.iter().cloned().for_each(visit);
    }

    fn host_ptr_range(&self, addr: VmAddr, len: usize) -> Option<NonNull<u8>> {
        let end = addr.checked_add(VmOffset::new(len.max(1)))?;
        self.ranges
            .iter()
            .find(|range| range.start <= addr && end <= range.end)?;
        NonNull::new(addr.as_mut_ptr())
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
