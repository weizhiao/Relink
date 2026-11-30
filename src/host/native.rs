//! Ownership of a native dlopen reference.
use super::{
    HostApi,
    api::DlClose,
    error::{last_error, metadata},
};
use crate::{
    IoError, Result,
    elf::{ElfHeader, ElfPhdr},
    input::Path,
    memory::VmAddr,
};
use alloc::ffi::CString;
use core::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr::NonNull,
};

/// Public System V prefix shared by the Linux native loaders.
#[repr(C)]
struct LinkMapPrefix {
    addr: usize,
    name: *const c_char,
    dynamic: *const c_void,
    next: *mut LinkMapPrefix,
}

#[repr(C)]
pub(super) struct NativeDebug {
    version: c_int,
    head: *mut LinkMapPrefix,
    brk: usize,
    state: c_int,
    pub(super) loader_base: usize,
}

impl NativeDebug {
    /// The native loader must have finished publishing its debug list. Its maps
    /// must remain stable for the duration of the borrow.
    pub(super) unsafe fn current<'a>() -> Result<&'a Self> {
        #[cfg(target_env = "gnu")]
        let ptr = {
            unsafe extern "C" {
                static mut _r_debug: NativeDebug;
            }
            &raw const _r_debug
        };
        #[cfg(all(target_env = "musl", not(target_feature = "crt-static")))]
        let ptr = unsafe {
            unsafe extern "C" {
                static _dl_debug_addr: *const NativeDebug;
            }
            _dl_debug_addr
        };
        #[cfg(all(target_env = "musl", target_feature = "crt-static"))]
        let ptr: *const Self = core::ptr::null();
        unsafe { ptr.as_ref() }
            .filter(|debug| debug.version >= 1 && !debug.head.is_null())
            .ok_or_else(|| metadata("native loader debug list unavailable"))
    }

    pub(super) fn maps(&self) -> impl Iterator<Item = NativeMap<'_>> {
        unsafe { NativeMap::list(self.head.cast()) }
    }
}

/// The ELF header and program headers must be mapped in file order at `ehdr`
/// and remain readable for the borrowed lifetime.
pub(super) unsafe fn mapped_phdrs<'a>(ehdr: *const ElfHeader) -> &'a [ElfPhdr] {
    let header = unsafe { &*ehdr };
    let ptr = unsafe { ehdr.byte_add(header.e_phoff()).cast::<ElfPhdr>() };
    unsafe { core::slice::from_raw_parts(ptr, header.e_phnum()) }
}

pub(super) struct NativeMap<'a> {
    pub(super) raw: NonNull<c_void>,
    pub(super) base: VmAddr,
    pub(super) name: &'a CStr,
}

impl<'a> NativeMap<'a> {
    /// All entries from `head` onward must remain valid and stable throughout iteration.
    pub(super) unsafe fn list(head: *mut c_void) -> impl Iterator<Item = Self> {
        let mut cursor = head.cast::<LinkMapPrefix>();
        core::iter::from_fn(move || {
            let raw = NonNull::new(cursor)?;
            cursor = unsafe { (*raw.as_ptr()).next };
            Some(unsafe { Self::from_ptr(raw.cast()) })
        })
    }

    /// The native map and its name must stay valid for the borrowed lifetime.
    pub(super) unsafe fn from_ptr(raw: NonNull<c_void>) -> Self {
        let prefix = unsafe { raw.cast::<LinkMapPrefix>().as_ref() };
        let name = if prefix.name.is_null() {
            c""
        } else {
            unsafe { CStr::from_ptr(prefix.name) }
        };
        Self {
            raw,
            base: VmAddr::new(prefix.addr),
            name,
        }
    }

    /// Borrows the native program headers while the map is retained.
    ///
    /// The callback must provide an immutable table valid for the map's lifetime.
    pub(super) unsafe fn phdrs(&self, api: &HostApi) -> Result<&[ElfPhdr]> {
        struct Query {
            base: usize,
            result: Option<(*const ElfPhdr, usize)>,
        }

        unsafe extern "C" fn visit(
            info: *mut libc::dl_phdr_info,
            _: usize,
            data: *mut c_void,
        ) -> c_int {
            let query = unsafe { &mut *data.cast::<Query>() };
            if unsafe { (*info).dlpi_addr as usize } != query.base {
                return 0;
            }
            let ptr = unsafe { (*info).dlpi_phdr.cast::<ElfPhdr>() };
            let count = unsafe { (*info).dlpi_phnum as usize };
            if !ptr.is_null() && count != 0 {
                query.result = Some((ptr, count));
            }
            1
        }
        let mut query = Query {
            base: self.base.get(),
            result: None,
        };
        unsafe { (api.dl_iterate_phdr)(Some(visit), (&raw mut query).cast()) };
        let (ptr, count) = query
            .result
            .ok_or_else(|| metadata("program headers missing from dl_iterate_phdr"))?;
        Ok(unsafe { core::slice::from_raw_parts(ptr, count) })
    }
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
            .map(|path| {
                let bytes = path.as_bytes();
                // dlopen searches bare names. Open them relative to the current directory.
                if bytes.contains(&b'/') {
                    CString::new(bytes)
                } else {
                    CString::new([b"./".as_slice(), bytes].concat())
                }
                .map_err(|_| IoError::NullByteInPath)
            })
            .transpose()?;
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

    pub(super) fn link_map(&self, api: &HostApi) -> Result<NativeMap<'_>> {
        let mut link_map: *mut c_void = core::ptr::null_mut();
        // Both glibc and musl define RTLD_DI_LINKMAP as 2 in dlfcn.h.
        const RTLD_DI_LINKMAP: c_int = 2;
        let status =
            unsafe { (api.dlinfo)(self.handle(), RTLD_DI_LINKMAP, (&raw mut link_map).cast()) };
        if status != 0 {
            return Err(last_error(api, "dlinfo(RTLD_DI_LINKMAP)"));
        }
        let raw = NonNull::new(link_map).ok_or_else(|| metadata("missing native link map"))?;
        Ok(unsafe { NativeMap::from_ptr(raw) })
    }

    #[cfg(target_env = "gnu")]
    pub(super) fn tls_module_id(&self, api: &HostApi, _base: VmAddr) -> Result<usize> {
        let mut id = 0usize;
        let status =
            unsafe { (api.dlinfo)(self.handle(), libc::RTLD_DI_TLS_MODID, (&raw mut id).cast()) };
        if status != 0 {
            return Err(last_error(api, "dlinfo(RTLD_DI_TLS_MODID)"));
        }
        Ok(id)
    }

    #[cfg(target_env = "musl")]
    pub(super) fn tls_module_id(&self, api: &HostApi, base: VmAddr) -> Result<usize> {
        struct Query {
            base: VmAddr,
            id: usize,
        }

        unsafe extern "C" fn visit(
            info: *mut libc::dl_phdr_info,
            size: usize,
            data: *mut c_void,
        ) -> c_int {
            let query = unsafe { &mut *data.cast::<Query>() };
            if size < core::mem::offset_of!(libc::dl_phdr_info, dlpi_tls_modid) + size_of::<usize>()
                || unsafe { (*info).dlpi_addr as usize } != query.base.get()
            {
                return 0;
            }
            query.id = unsafe { (*info).dlpi_tls_modid };
            1
        }

        let mut query = Query { base, id: 0 };
        unsafe { (api.dl_iterate_phdr)(Some(visit), (&raw mut query).cast()) };
        Ok(query.id)
    }
}

impl Drop for NativeLibrary {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.handle());
        }
    }
}
