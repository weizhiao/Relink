//! Import a module through the entry points of its native Linux loader.
use super::{
    HostModule,
    error::metadata,
    memory::HostMemory,
    native::{NativeDebug, NativeLibrary, NativeMap, mapped_phdrs},
    tls::HostTls,
};
use crate::{
    Domain, Result,
    arch::NativeArch,
    elf::{ElfProgramType, ElfSymbolType},
    image::SymbolLookup,
    input::Path,
    memory::VmOffset,
    sync::Arc,
    tls::{DefaultTlsResolver, TlsIndex, TlsModuleId, TlsTpOffset},
};
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

type DlOpen = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
pub(super) type DlInfo = unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int;
type DlIteratePhdr = unsafe extern "C" fn(
    Option<unsafe extern "C" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int>,
    *mut c_void,
) -> c_int;
pub(super) type DlClose = unsafe extern "C" fn(*mut c_void) -> c_int;
type DlError = unsafe extern "C" fn() -> *mut c_char;
pub(super) type TlsGetAddr = unsafe extern "C" fn(*const TlsIndex) -> *mut u8;

/// Entry points of one native Linux loader.
///
/// The module retains the callbacks needed for TLS access and releasing the handle.
#[derive(Clone, Copy)]
pub struct HostApi {
    /// Opens a native shared object.
    pub dlopen: DlOpen,
    /// Queries the native link map or TLS registration.
    pub dlinfo: DlInfo,
    /// Enumerates loaded objects and their program headers through the native loader.
    /// Each reported table must remain at a stable address, readable and immutable
    /// on all threads while a handle to its object is retained.
    pub dl_iterate_phdr: DlIteratePhdr,
    /// Takes the loader's diagnostic for the current thread.
    pub dlerror: DlError,
    /// Releases a reference acquired by `dlopen`.
    pub dlclose: DlClose,
    /// The native loader's `__tls_get_addr` entry point.
    pub tls_get_addr: TlsGetAddr,
    /// Returns the signed offset from the thread pointer to this module's static TLS block.
    ///
    /// `link_map` points to the host loader's `struct link_map` for the opened library,
    /// obtained via `dlinfo(handle, RTLD_DI_LINKMAP, &link_map)`. The library handle
    /// keeps it valid throughout the call. Treat it as read-only. `id` is the TLS
    /// module ID assigned by that same loader.
    ///
    /// Private TLS fields depend on the host loader's ABI. Return `None` if the
    /// static offset cannot be determined for this module.
    pub tls_tp_offset:
        Option<unsafe fn(link_map: *mut c_void, id: TlsModuleId) -> Option<TlsTpOffset>>,
}

// glibc and musl expose the same dlinfo ABI. Rust's libc only declares it on glibc.
unsafe extern "C" {
    fn dlinfo(handle: *mut c_void, request: c_int, info: *mut c_void) -> c_int;
}

impl Default for HostApi {
    /// Uses the process's native loader entry points.
    ///
    /// # Panics
    /// With statically linked glibc, panics if the process does not export `__tls_get_addr`.
    fn default() -> Self {
        cfg_if::cfg_if! {
            if #[cfg(all(target_env = "gnu", target_feature = "crt-static"))] {
                // Static glibc archives can omit the dynamic loader's TLS entry.
                let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__tls_get_addr".as_ptr()) };
                assert!(!address.is_null(), "host loader does not export __tls_get_addr");
                let tls_get_addr = unsafe { core::mem::transmute::<*mut c_void, TlsGetAddr>(address) };
            } else {
                unsafe extern "C" {
                    fn __tls_get_addr(index: *const TlsIndex) -> *mut u8;
                }
                let tls_get_addr = __tls_get_addr;
            }
        }
        Self {
            dlopen: libc::dlopen,
            dl_iterate_phdr: libc::dl_iterate_phdr,
            dlinfo,
            dlerror: libc::dlerror,
            dlclose: libc::dlclose,
            tls_get_addr,
            tls_tp_offset: None,
        }
    }
}

impl HostApi {
    /// Finds the original loader entry points in the process's initial namespace.
    ///
    /// Use this during startup when the program interposes libdl. Lookup reads the
    /// exports of the mapped interpreter and C runtime directly.
    ///
    /// # Safety
    /// The native loader must be initialized, its debug list and runtime ELF
    /// metadata must be valid, and no thread may change the list during discovery.
    /// The native libraries providing these entry points must remain loaded while
    /// the table or modules opened with it are in use.
    pub unsafe fn discover() -> Result<Self> {
        let debug = unsafe { NativeDebug::current() }?;
        let mut providers = Vec::new();
        for map in debug.maps().skip(1) {
            let path = Path::new(map.name);
            let name = path.file_name();
            let runtime = matches!(name, b"libc.so.6" | b"libdl.so.2")
                || name.starts_with(b"libc-")
                || name.starts_with(b"libdl-");
            if map.base.get() != debug.loader_base && !runtime {
                continue;
            }
            // The native interpreter and runtime DSOs map their ELF header at their load bias.
            let phdrs = unsafe { mapped_phdrs(map.base.as_ptr()) };
            let memory = HostMemory::new(map.base, phdrs)?;
            let dynamic = memory.dynamic(path, phdrs)?;
            if map.base.get() == debug.loader_base
                || matches!(dynamic.search.soname(), Some(b"libc.so.6" | b"libdl.so.2"))
            {
                providers.push((map.base, dynamic.exports));
            }
        }

        let entry = |name: &[u8]| {
            providers
                .iter()
                .find_map(|(base, exports)| {
                    let symbol = exports.lookup(&mut SymbolLookup::new(name))?;
                    if symbol.symbol_type() != ElfSymbolType::FUNC {
                        return None;
                    }
                    let value = symbol.st_value();
                    Some(if symbol.st_shndx().is_abs() {
                        value
                    } else {
                        (*base + VmOffset::new(value)).get()
                    } as *const ())
                })
                .ok_or_else(|| {
                    metadata(alloc::format!(
                        "missing native entry point {}",
                        name.escape_ascii()
                    ))
                })
        };
        // Each field specifies the C ABI of the corresponding native export.
        macro_rules! function {
            ($name:literal, $ty:ty) => {
                unsafe { core::mem::transmute::<*const (), $ty>(entry($name)?) }
            };
        }
        Ok(Self {
            dlopen: function!(b"dlopen", DlOpen),
            dlinfo: function!(b"dlinfo", DlInfo),
            dl_iterate_phdr: function!(b"dl_iterate_phdr", DlIteratePhdr),
            dlerror: function!(b"dlerror", DlError),
            dlclose: function!(b"dlclose", DlClose),
            tls_get_addr: function!(b"__tls_get_addr", TlsGetAddr),
            tls_tp_offset: None,
        })
    }

    /// Opens a native library and imports its exports into `domain` under `name`.
    ///
    /// Uses `RTLD_NOW | RTLD_LOCAL`; the returned module retains the native handle.
    /// Its address span includes BSS and gaps between nonempty `PT_LOAD` segments.
    /// Reopening the same native mapping yields the same source identity.
    /// The host manages initialization, finalization, and TLS storage. Imported addresses
    /// refer to the current process and must be interpreted accordingly by `domain`.
    /// Initial-exec TLS requires a static offset supplied by `tls_tp_offset`.
    /// Exact version lookup requires the `version` feature.
    /// Exports retain their ELF definitions in the opened mapping. Looking up an IFUNC
    /// calls its resolver through the domain's executor to obtain the implementation.
    ///
    /// Paths are used without SONAME searching. Relative paths, including bare
    /// filenames, are relative to the current directory. Export metadata is read
    /// from the mapped image using its program headers.
    ///
    /// # Safety
    /// Loading, resolving IFUNCs, and unloading can execute arbitrary native code.
    /// That code must be safe to execute for the lifetime of the returned module.
    /// The loaded image must have valid, readable ELF metadata. Its constructors
    /// can run before this method finishes reading that metadata. Program headers
    /// must satisfy the lifetime requirements of [`Self::dl_iterate_phdr`].
    /// All callbacks must belong to the same native loader. TLS and close callbacks
    /// must remain callable on any thread for the module's lifetime. A supplied
    /// static TLS offset must identify this module's TLS block in every thread.
    pub unsafe fn open(
        &self,
        domain: &Domain<NativeArch, DefaultTlsResolver>,
        path: impl AsRef<Path>,
        name: impl AsRef<[u8]>,
    ) -> Result<HostModule> {
        let path = path.as_ref();
        let library = Arc::new(unsafe { NativeLibrary::open(self, Some(path)) }?);
        let map = library.link_map(self)?;
        let phdrs = unsafe { map.phdrs(self) }?;
        let tls = unsafe { HostTls::register(self, &library, &map, phdrs, domain.tls_resolver()) }?;
        unsafe {
            HostModule::new(
                domain,
                name.as_ref().into(),
                &map,
                path,
                phdrs,
                tls,
                Some(library.clone()),
            )
        }
    }

    /// Imports the kernel vDSO in the initial native namespace, if present.
    ///
    /// # Safety
    /// The callbacks must describe the process's native loader. Its debug list
    /// must remain stable during this call.
    pub unsafe fn open_vdso(
        &self,
        domain: &Domain<NativeArch, DefaultTlsResolver>,
    ) -> Result<Option<HostModule>> {
        let ehdr = crate::os::getauxval(libc::AT_SYSINFO_EHDR as usize);
        if ehdr == 0 {
            return Ok(None);
        }
        // The kernel supplies the vDSO's mapped ELF header for the process lifetime.
        let phdrs = unsafe { mapped_phdrs(ehdr as *const _) };
        let first = phdrs
            .iter()
            .find(|p| p.program_type() == ElfProgramType::LOAD && p.p_offset() == 0)
            .ok_or_else(|| metadata("vDSO ELF header outside PT_LOAD"))?;
        let base = ehdr.wrapping_sub(first.p_vaddr().get());
        let main = unsafe { NativeLibrary::open(self, None) }?;
        let head = main.link_map(self)?;
        let map = unsafe { NativeMap::list(head.raw.as_ptr()) }
            .find(|map| map.base.get() == base)
            .ok_or_else(|| metadata("vDSO missing from native link map"))?;
        unsafe {
            HostModule::new(
                domain,
                map.name.to_bytes().into(),
                &map,
                Path::new(map.name),
                phdrs,
                None,
                None,
            )
        }
        .map(Some)
    }

    /// Imports the running main executable from its native mapping.
    ///
    /// Uses the handle returned by `dlopen(NULL, RTLD_NOW)`. The module keeps the
    /// host loader's name, which can be empty. Its program headers and dynamic
    /// metadata come from the mapped executable. For `$ORIGIN`, the search path
    /// uses `current_exe()`, falling back to the loader's name if unavailable.
    ///
    /// # Safety
    /// The callbacks must belong to the same native loader and describe a valid
    /// dynamically linked main executable. Its ELF metadata must be readable, and
    /// executing its IFUNC resolvers must be safe. Program headers must satisfy
    /// the lifetime requirements of [`Self::dl_iterate_phdr`]. The TLS and close callbacks have
    /// the same lifetime and threading requirements as in [`Self::open`].
    pub unsafe fn open_main(
        &self,
        domain: &Domain<NativeArch, DefaultTlsResolver>,
    ) -> Result<HostModule> {
        let library = Arc::new(unsafe { NativeLibrary::open(self, None) }?);
        let map = library.link_map(self)?;
        let phdrs = unsafe { map.phdrs(self) }?;
        let executable = std::env::current_exe();
        let path = executable
            .as_ref()
            .map_or(Path::new(map.name), AsRef::as_ref);
        let tls = unsafe { HostTls::register(self, &library, &map, phdrs, domain.tls_resolver()) }?;
        unsafe {
            HostModule::new(
                domain,
                map.name.to_bytes().into(),
                &map,
                path,
                phdrs,
                tls,
                Some(library.clone()),
            )
        }
    }
}
