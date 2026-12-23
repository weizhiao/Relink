use core::{
    ffi::c_void,
    ptr::{self, NonNull},
};

use crate::{Result, os::ProtFlags};

use super::{RegionAccess, VmAddr};

type Protect = unsafe fn(VmAddr, usize, ProtFlags) -> Result<()>;
type Release = unsafe fn(VmAddr, usize) -> Result<()>;

/// Host-addressable region. Owned mappings release the original allocation on drop.
pub struct HostRegion {
    host_ptr: *mut c_void,
    len: usize,
    protect: Option<Protect>,
    allocation: Option<HostAllocation>,
}

struct HostAllocation {
    addr: VmAddr,
    len: usize,
    release: Release,
}

impl Drop for HostRegion {
    fn drop(&mut self) {
        if let Some(allocation) = &self.allocation
            && let Err(err) = unsafe { (allocation.release)(allocation.addr, allocation.len) }
        {
            crate::logging::error!("failed to release mapped region: {err}");
        }
    }
}

impl HostRegion {
    /// Borrows a host mapping. Pass a protection function for mutable page permissions.
    ///
    /// # Safety
    /// The owner must keep the range mapped for the region's lifetime and coordinate
    /// access and permission changes with all aliases. If supplied, `protect` must
    /// support calls on page-aligned subranges of this mapping from any thread.
    pub unsafe fn borrowed(host_ptr: *mut c_void, len: usize, protect: Option<Protect>) -> Self {
        Self {
            host_ptr,
            len,
            protect,
            allocation: None,
        }
    }

    /// Takes ownership of a mapping, including padding outside its visible range.
    ///
    /// # Safety
    /// The visible range must lie within `allocation` and satisfy the access and
    /// protection requirements of [`Self::borrowed`]. The caller must transfer
    /// exclusive ownership of the allocation. Calling `release` with its original
    /// address and length must release the allocation on any thread.
    pub unsafe fn owned(
        host_ptr: *mut c_void,
        len: usize,
        protect: Option<Protect>,
        allocation: (VmAddr, usize),
        release: Release,
    ) -> Self {
        let (addr, allocation_len) = allocation;
        Self {
            host_ptr,
            len,
            protect,
            allocation: Some(HostAllocation {
                addr,
                len: allocation_len,
                release,
            }),
        }
    }
}

impl RegionAccess for HostRegion {
    #[inline]
    fn addr(&self) -> VmAddr {
        VmAddr::new(self.host_ptr as usize)
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    unsafe fn mprotect(&self, addr: VmAddr, len: usize, prot: ProtFlags) -> Result<()> {
        match self.protect {
            Some(protect) => unsafe { protect(addr, len, prot) },
            None => Ok(()),
        }
    }

    #[inline]
    unsafe fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<()> {
        if src.is_empty() {
            return Ok(());
        }
        unsafe {
            ptr::copy_nonoverlapping(
                src.as_ptr(),
                self.host_ptr.cast::<u8>().add(offset),
                src.len(),
            );
        }
        Ok(())
    }

    #[inline]
    unsafe fn zero_bytes(&self, offset: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        unsafe {
            ptr::write_bytes(self.host_ptr.cast::<u8>().add(offset), 0, len);
        }
        Ok(())
    }

    #[inline]
    unsafe fn borrow_bytes(&self, offset: usize, len: usize) -> Option<&'static [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        Some(unsafe { core::slice::from_raw_parts(self.host_ptr.cast::<u8>().add(offset), len) })
    }

    #[inline]
    unsafe fn host_ptr(&self, offset: usize) -> Option<NonNull<u8>> {
        Some(unsafe { NonNull::new_unchecked(self.host_ptr.cast::<u8>().add(offset)) })
    }

    #[inline]
    unsafe fn code_ptr(&self, offset: usize) -> Option<NonNull<u8>> {
        unsafe { self.host_ptr(offset) }
    }
}

// SAFETY: the backing remains valid across threads while a mapped handle exists.
unsafe impl Send for HostRegion {}
// SAFETY: callers of the unsafe byte operations must synchronize memory access.
unsafe impl Sync for HostRegion {}
