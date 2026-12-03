//! Ownership of a native dlopen reference and its mapped image.
use super::{HostApi, api::DlClose, error::last_error};
use crate::{
    IoError, Result,
    elf::{ElfHeader, ElfPhdr},
    input::Path,
    memory::VmAddr,
};
use alloc::{borrow::Cow, ffi::CString};
use core::{
    ffi::{CStr, c_void},
    ptr::NonNull,
};

pub(super) struct NativeImage<'a> {
    pub base: VmAddr,
    pub name: Cow<'a, CStr>,
    pub phdrs: &'a [ElfPhdr],
    #[cfg(target_os = "linux")]
    pub link_map: NonNull<c_void>,
    #[cfg(any(target_os = "android", target_env = "musl"))]
    pub tls_id: usize,
}

/// The ELF header and program headers must be mapped in file order at `ehdr`
/// and remain readable for the borrowed lifetime.
pub(super) unsafe fn mapped_phdrs<'a>(ehdr: *const ElfHeader) -> &'a [ElfPhdr] {
    let header = unsafe { &*ehdr };
    let ptr = unsafe { ehdr.byte_add(header.e_phoff()).cast::<ElfPhdr>() };
    unsafe { core::slice::from_raw_parts(ptr, header.e_phnum()) }
}

pub(super) struct NativeLibrary {
    handle: NonNull<c_void>,
    close: DlClose,
}

// The native loader synchronizes access to its handles. The last owner closes it.
unsafe impl Send for NativeLibrary {}
unsafe impl Sync for NativeLibrary {}

impl NativeLibrary {
    pub(super) unsafe fn open(api: &HostApi, path: Option<&Path>) -> Result<Self> {
        let path = path
            .map(|p| CString::new(p.as_bytes()))
            .transpose()
            .map_err(|_| IoError::NullByteInPath)?;
        let flags = libc::RTLD_NOW | libc::RTLD_LOCAL;
        let handle = unsafe {
            (api.dlopen)(
                path.as_ref().map_or(core::ptr::null(), |p| p.as_ptr()),
                flags,
            )
        };
        NonNull::new(handle)
            .map(|handle| Self {
                handle,
                close: api.dlclose,
            })
            .ok_or_else(|| last_error(api, "dlopen"))
    }

    pub(super) fn handle(&self) -> *mut c_void {
        self.handle.as_ptr()
    }
}

impl Drop for NativeLibrary {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.handle.as_ptr());
        }
    }
}
