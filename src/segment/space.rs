use crate::{
    ByteRepr, MmapError, Result,
    memory::{ImageMemory, MappedView, RegionAccess, VmAddr, VmOffset},
    os::ProtFlags,
};
use core::{
    fmt::{self, Display},
    ops::Range,
    ptr::NonNull,
};

/// A contiguous ELF mapping at an offset relative to the image base.
pub(crate) struct ElfSegments<R: RegionAccess> {
    base: VmAddr,
    region: R,
}

impl<R: RegionAccess> Display for ElfSegments<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let range = self.range();
        write!(
            f,
            "base: {}, range: {}..{} (+{} len 0x{:x})",
            self.base,
            range.start,
            range.end,
            range.start.wrapping_offset_from(self.base),
            self.region.len()
        )
    }
}

impl<R: RegionAccess> ElfSegments<R> {
    #[inline]
    pub(crate) fn contains_range(&self, addr: VmAddr, len: usize) -> bool {
        // The mapping cannot wrap, so addresses below its start produce
        // a wrapping offset greater than the entire region.
        self.region
            .len()
            .checked_sub(len)
            .is_some_and(|last| self.region_offset(addr) <= last)
    }

    #[inline]
    fn region_offset(&self, addr: VmAddr) -> usize {
        addr.wrapping_offset_from(self.region.addr()).get()
    }

    /// Describes a contiguous mapped region and the load base used for ELF offsets.
    pub(crate) fn new(region: R, base: VmAddr) -> Self {
        let start = region.addr();
        let len = region.len();
        assert!(
            start.wrapping_offset_from(base).checked_add(len).is_some(),
            "ELF mapped range overflowed"
        );
        assert!(
            start.checked_add(VmOffset::new(len)).is_some(),
            "ELF mapped address range overflowed"
        );
        Self { base, region }
    }

    /// Returns whether the mapping contains `addr`.
    #[inline]
    pub(crate) fn contains_addr(&self, addr: VmAddr) -> bool {
        self.range().contains(&addr)
    }

    /// Returns the half-open range of runtime addresses covered by this mapping.
    #[inline]
    pub(crate) fn range(&self) -> Range<VmAddr> {
        let start = self.region.addr();
        start..start + VmOffset::new(self.region.len())
    }

    /// Copies a fixed-size record without requiring an aligned address.
    #[inline]
    pub(crate) fn read_array<const N: usize>(&self, offset: VmOffset) -> Result<[u8; N]> {
        Ok(self.read_view::<[u8; N]>(offset, N)?[0])
    }

    /// Borrows typed entries at an ELF virtual offset relative to the load base.
    #[inline]
    pub(crate) fn read_view<T: ByteRepr + 'static>(
        &self,
        offset: VmOffset,
        byte_len: usize,
    ) -> Result<MappedView<T>> {
        let addr = self.base + offset;
        if !self.contains_range(addr, byte_len) {
            return Err(MmapError::InvalidRange.into());
        }
        let bytes = if byte_len == 0 {
            &[]
        } else {
            unsafe { self.region.borrow_bytes(self.region_offset(addr), byte_len) }
                .ok_or(MmapError::HostPointerUnavailable)?
        };
        let slice = crate::try_cast_bytes(bytes).ok_or(MmapError::InvalidViewLayout)?;
        Ok(MappedView::from_slice(slice))
    }

    /// Reads typed entries from `offset` to the end of its mapped range.
    ///
    /// This is useful for ELF tables such as `DT_SYMTAB`, whose dynamic tags
    /// provide a base address but no logical entry count. The returned view is
    /// bounded by mapped memory; callers must still obtain valid indices from
    /// the table's associated metadata.
    pub(crate) fn read_tail_view<T: ByteRepr + 'static>(
        &self,
        offset: VmOffset,
    ) -> Result<MappedView<T>> {
        let entry_size = core::mem::size_of::<T>();
        if entry_size == 0 {
            return Err(MmapError::InvalidViewLayout.into());
        }

        let addr = self.base + offset;
        let remaining = self
            .range()
            .end
            .checked_offset_from(addr)
            .ok_or(MmapError::InvalidRange)?
            .get();
        if remaining < entry_size {
            return Err(MmapError::InvalidRange.into());
        }
        self.read_view(offset, remaining - remaining % entry_size)
    }

    #[inline]
    pub(crate) fn zero_bytes(&self, addr: VmAddr, len: usize) -> Result<()> {
        debug_assert!(self.contains_range(addr, len));
        unsafe { self.region.zero_bytes(self.region_offset(addr), len) }
    }

    #[inline]
    pub(crate) fn mprotect(&self, addr: VmAddr, len: usize, prot: ProtFlags) -> Result<()> {
        debug_assert!(self.contains_range(addr, len));
        unsafe { self.region.mprotect(addr, len, prot) }
    }

    /// Returns the base address of the mapped memory as a raw integer.
    #[inline]
    pub(crate) fn base(&self) -> VmAddr {
        self.base
    }
}

impl<R: RegionAccess> ImageMemory for ElfSegments<R> {
    #[inline]
    fn base(&self) -> VmAddr {
        self.base()
    }

    fn visit_ranges(&self, visit: &mut dyn FnMut(Range<VmAddr>)) {
        let range = self.range();
        if !range.is_empty() {
            visit(range);
        }
    }

    #[inline]
    fn host_ptr_range(&self, addr: VmAddr, len: usize) -> Option<NonNull<u8>> {
        if !self.contains_range(addr, len.max(1)) {
            return None;
        }
        unsafe { self.region.host_ptr(self.region_offset(addr)) }
    }

    #[inline]
    fn code_ptr(&self, addr: VmAddr) -> Option<NonNull<u8>> {
        if !self.contains_addr(addr) {
            return None;
        }
        unsafe { self.region.code_ptr(self.region_offset(addr)) }
    }

    #[inline]
    unsafe fn read_bytes(&self, addr: VmAddr, dst: &mut [u8]) -> Result<()> {
        let offset = addr.wrapping_offset_from(self.base);
        dst.copy_from_slice(&self.read_view::<u8>(offset, dst.len())?);
        Ok(())
    }

    #[inline]
    unsafe fn write_bytes(&self, addr: VmAddr, src: &[u8]) -> Result<()> {
        if !self.contains_range(addr, src.len()) {
            return Err(MmapError::InvalidRange.into());
        }
        unsafe { self.region.write_bytes(self.region_offset(addr), src) }
    }
}
