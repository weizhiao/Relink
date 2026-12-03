//! Resolve mapped images through the glibc or musl link map.
use super::{
    HostApi,
    error::{last_error, metadata},
    library::{NativeImage, NativeLibrary, mapped_phdrs},
};
use crate::{
    Result,
    elf::{ElfHeader, ElfPhdr, ElfProgramType},
    input::Path,
    memory::VmAddr,
};
use alloc::borrow::Cow;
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
}

impl NativeLibrary {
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
    pub(super) fn tls_module_id(&self, api: &HostApi) -> Result<usize> {
        let mut id = 0usize;
        let status =
            unsafe { (api.dlinfo)(self.handle(), libc::RTLD_DI_TLS_MODID, (&raw mut id).cast()) };
        if status != 0 {
            return Err(last_error(api, "dlinfo(RTLD_DI_TLS_MODID)"));
        }
        Ok(id)
    }

    pub(super) unsafe fn image(
        &self,
        api: &HostApi,
        _path: Option<&Path>,
    ) -> Result<NativeImage<'_>> {
        struct Query {
            base: usize,
            phdrs: Option<(*const ElfPhdr, usize)>,
            #[cfg(target_env = "musl")]
            tls_id: usize,
        }

        unsafe extern "C" fn visit(
            info: *mut libc::dl_phdr_info,
            _size: usize,
            data: *mut c_void,
        ) -> c_int {
            let query = unsafe { &mut *data.cast::<Query>() };
            if unsafe { (*info).dlpi_addr as usize } != query.base {
                return 0;
            }
            let ptr = unsafe { (*info).dlpi_phdr.cast::<ElfPhdr>() };
            let count = unsafe { (*info).dlpi_phnum as usize };
            if !ptr.is_null() && count != 0 {
                query.phdrs = Some((ptr, count));
                #[cfg(target_env = "musl")]
                if _size
                    >= core::mem::offset_of!(libc::dl_phdr_info, dlpi_tls_modid)
                        + size_of::<usize>()
                {
                    query.tls_id = unsafe { (*info).dlpi_tls_modid };
                }
            }
            1
        }
        let map = self.link_map(api)?;
        let mut query = Query {
            base: map.base.get(),
            phdrs: None,
            #[cfg(target_env = "musl")]
            tls_id: 0,
        };
        unsafe { (api.dl_iterate_phdr)(Some(visit), (&raw mut query).cast()) };
        let (ptr, count) = query
            .phdrs
            .ok_or_else(|| metadata("program headers missing from dl_iterate_phdr"))?;
        Ok(NativeImage {
            base: map.base,
            name: Cow::Borrowed(map.name),
            phdrs: unsafe { core::slice::from_raw_parts(ptr, count) },
            #[cfg(target_env = "musl")]
            tls_id: query.tls_id,
            link_map: map.raw,
        })
    }
}

/// `ehdr` must point to the kernel's process-lifetime vDSO mapping.
pub(super) unsafe fn vdso(api: &HostApi, ehdr: *const ElfHeader) -> Result<NativeImage<'static>> {
    let phdrs = unsafe { mapped_phdrs(ehdr) };
    let first = phdrs
        .iter()
        .find(|p| p.program_type() == ElfProgramType::LOAD && p.p_offset() == 0)
        .ok_or_else(|| metadata("vDSO ELF header outside PT_LOAD"))?;
    let base = VmAddr::new((ehdr as usize).wrapping_sub(first.p_vaddr().get()));
    let main = unsafe { NativeLibrary::open(api, None) }?;
    let head = main.link_map(api)?;
    let map = unsafe { NativeMap::list(head.raw.as_ptr()) }
        .find(|map| map.base == base)
        .ok_or_else(|| metadata("vDSO missing from native link map"))?;
    Ok(NativeImage {
        base,
        phdrs,
        name: Cow::Owned(map.name.into()),
        #[cfg(target_env = "musl")]
        tls_id: 0,
        link_map: map.raw,
    })
}
