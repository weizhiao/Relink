use core::ptr::{NonNull, copy_nonoverlapping, write_bytes};

use crate::{
    MmapError, Result,
    memory::{RegionAccess, VmAddr},
    os::{MadviseAdvice, MapFlags, Mmap, ProtFlags, SpaceInit, SpaceLayout},
};

/// A fixed-capacity mapping backed by caller-owned, host-accessible memory.
///
/// The mapper never allocates or releases memory.
#[derive(Clone, Copy, Debug)]
pub struct FixedMmap {
    addr: VmAddr,
    host: VmAddr,
    len: usize,
}

impl FixedMmap {
    /// Creates a mapper over a caller-owned fixed memory range.
    ///
    /// Relink relocates the image for `addr` and reads and writes it through
    /// `host`. The two ranges can alias the same storage or `host` can be a
    /// separate buffer for upload to the target.
    ///
    /// # Safety
    ///
    /// - `host..host + len` must remain valid and exclusively owned by this
    ///   mapper while any returned mapping exists.
    /// - Reserve `addr..addr + len` in the target address space. If the ranges
    ///   do not alias, copy the image to the target before executing any code,
    ///   including resolvers and initializers. Any callbacks must run in the
    ///   target address space.
    /// - Both addresses must be aligned to [`PageSize::Base`](crate::os::PageSize::Base).
    /// - The caller must prevent overlapping live mappings over the same range.
    #[inline]
    pub const unsafe fn new(addr: VmAddr, host: VmAddr, len: usize) -> Self {
        Self { addr, host, len }
    }

    #[inline]
    fn region(&self, addr: VmAddr, len: usize) -> Result<FixedRegion> {
        let offset = addr
            .get()
            .checked_sub(self.addr.get())
            .ok_or(MmapError::InvalidRange)?;
        let end = offset.checked_add(len).ok_or(MmapError::InvalidRange)?;
        if end > self.len {
            return Err(MmapError::InvalidRange.into());
        }

        Ok(FixedRegion(Self {
            addr,
            host: VmAddr::new(self.host.get() + offset),
            len,
        }))
    }
}

/// One mapped view produced by [`FixedMmap`].
pub struct FixedRegion(FixedMmap);

impl FixedRegion {
    #[inline]
    unsafe fn data_ptr(&self, offset: usize) -> *mut u8 {
        unsafe { self.0.host.as_mut_ptr::<u8>().add(offset) }
    }
}

impl RegionAccess for FixedRegion {
    #[inline]
    fn addr(&self) -> VmAddr {
        self.0.addr
    }

    #[inline]
    fn len(&self) -> usize {
        self.0.len
    }

    unsafe fn mprotect(&self, _addr: VmAddr, _len: usize, _prot: ProtFlags) -> Result<()> {
        Ok(())
    }

    unsafe fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<()> {
        unsafe { copy_nonoverlapping(src.as_ptr(), self.data_ptr(offset), src.len()) };
        Ok(())
    }

    unsafe fn zero_bytes(&self, offset: usize, len: usize) -> Result<()> {
        unsafe { write_bytes(self.data_ptr(offset), 0, len) };
        Ok(())
    }

    unsafe fn borrow_bytes(&self, offset: usize, len: usize) -> Option<&'static [u8]> {
        Some(unsafe { core::slice::from_raw_parts(self.data_ptr(offset), len) })
    }

    unsafe fn host_ptr(&self, offset: usize) -> Option<NonNull<u8>> {
        NonNull::new(unsafe { self.data_ptr(offset) })
    }
}

impl Mmap for FixedMmap {
    type Region = FixedRegion;

    unsafe fn create_space(
        &self,
        layout: SpaceLayout,
        _prot: ProtFlags,
        init: SpaceInit,
    ) -> Result<Self::Region> {
        if matches!(init, SpaceInit::File { .. }) {
            return Err(MmapError::FileMappingUnsupported.into());
        }
        let addr = layout.addr.unwrap_or(self.addr);
        if addr != self.addr || !layout.is_aligned(addr) {
            return Err(MmapError::InvalidRange.into());
        }
        let region = self.region(addr, layout.len)?;
        unsafe { region.zero_bytes(0, layout.len)? };
        Ok(region)
    }

    unsafe fn alias_space(&self, addr: VmAddr, len: usize) -> Result<Self::Region> {
        self.region(addr, len)
    }

    unsafe fn map_zero_at(
        &self,
        addr: VmAddr,
        len: usize,
        _prot: ProtFlags,
        _flags: MapFlags,
    ) -> Result<()> {
        let region = self.region(addr, len)?;
        unsafe { region.zero_bytes(0, len) }
    }

    unsafe fn madvise(&self, _addr: VmAddr, _len: usize, _behavior: MadviseAdvice) -> Result<()> {
        Ok(())
    }
}
