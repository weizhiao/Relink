//! Locate a pinned bionic image using the public API 30 program-header records.
use super::{
    HostApi,
    api::DlIteratePhdr,
    error::metadata,
    library::{NativeImage, NativeLibrary, mapped_phdrs},
};
use crate::{
    IoError, Result,
    elf::{ElfHeader, ElfPhdr},
    input::Path,
    memory::VmAddr,
    tls::TlsModuleId,
};
use alloc::{borrow::Cow, vec::Vec};
use core::{
    ffi::{CStr, c_int, c_void},
    ptr::NonNull,
};
use std::{
    ffi::OsStr,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
};

fn archive_entry(bytes: &[u8]) -> (&OsStr, &[u8]) {
    let split = bytes
        .windows(2)
        .position(|pair| pair == b"!/")
        .unwrap_or(bytes.len());
    (OsStr::from_bytes(&bytes[..split]), &bytes[split..])
}

/// Bionic reports the real path of the file, including the entry suffix for APK-backed DSOs.
pub(super) fn library_path(path: &Path) -> Result<Cow<'_, [u8]>> {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'/') {
        return Ok(Cow::Borrowed(bytes));
    }
    if bytes.contains(&0) {
        return Err(IoError::NullByteInPath.into());
    }
    let (file, entry) = archive_entry(bytes);
    let real = std::fs::canonicalize(file).map_err(|err| IoError::OpenFailed {
        path: bytes.into(),
        code: err.raw_os_error().unwrap_or(libc::EIO) as u32,
    })?;
    let mut path = real.as_os_str().as_bytes().to_vec();
    path.extend_from_slice(entry);
    Ok(Cow::Owned(path))
}

fn visit_images<F>(iterate: DlIteratePhdr, mut visit: F) -> Result<()>
where
    F: FnMut(&libc::dl_phdr_info) -> bool,
{
    unsafe extern "C" fn callback<F: FnMut(&libc::dl_phdr_info) -> bool>(
        info: *mut libc::dl_phdr_info,
        size: usize,
        data: *mut c_void,
    ) -> c_int {
        if size < size_of::<libc::dl_phdr_info>() {
            return -1;
        }
        let visit = unsafe { &mut *data.cast::<F>() };
        c_int::from(visit(unsafe { &*info }))
    }
    let status = unsafe { iterate(Some(callback::<F>), (&raw mut visit).cast()) };
    if status < 0 {
        return Err(metadata(
            "Android host imports require API level 30 or later",
        ));
    }
    Ok(())
}

impl NativeLibrary {
    /// Resolve a name-only open to the path reported for the same bionic handle.
    unsafe fn loaded_path(&self, api: &HostApi, name: &Path) -> Result<Vec<u8>> {
        // Copy the names before making any further loader calls.
        let mut paths = Vec::new();
        visit_images(api.dl_iterate_phdr, |info| {
            if !info.dlpi_name.is_null() {
                let path = unsafe { CStr::from_ptr(info.dlpi_name) };
                if path.to_bytes().starts_with(b"/") {
                    paths.push(path.to_owned());
                }
            }
            false
        })?;
        // Usually the basename matches. A DT_SONAME may also differ from the filename.
        if let Some(i) = paths
            .iter()
            .position(|p| Path::new(p.as_c_str()).file_name() == name.as_bytes())
        {
            paths.swap(0, i);
        }
        for path in paths {
            let probe = unsafe { (api.dlopen)(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
            if probe.is_null() {
                unsafe { (api.dlerror)() };
                continue;
            }
            let same = probe == self.handle();
            unsafe { (api.dlclose)(probe) };
            if same {
                return Ok(path.into_bytes());
            }
        }
        Err(metadata(
            "could not identify the Android library opened by name",
        ))
    }

    /// The handle must pin the uniquely matching mapping. The loader's reported paths
    /// must continue to identify their files throughout lookup.
    pub(super) unsafe fn image(
        &self,
        api: &HostApi,
        path: Option<&Path>,
    ) -> Result<NativeImage<'_>> {
        let probed_path;
        let query = match path {
            Some(path) => {
                let path = if path.as_bytes().contains(&b'/') {
                    path
                } else {
                    probed_path = unsafe { self.loaded_path(api, path) }?;
                    Path::new(probed_path.as_slice())
                };
                let (file, entry) = archive_entry(path.as_bytes());
                let stat = std::fs::metadata(file).map_err(metadata)?;
                ImageQuery::Library {
                    path,
                    dev: stat.dev(),
                    ino: stat.ino(),
                    entry,
                }
            }
            None => {
                ImageQuery::Phdr(crate::os::getauxval(libc::AT_PHDR as usize) as *const ElfPhdr)
            }
        };
        unsafe { query.find(api) }
    }
}

/// `ehdr` must point to the kernel's process-lifetime vDSO mapping.
pub(super) unsafe fn vdso(api: &HostApi, ehdr: *const ElfHeader) -> Result<NativeImage<'static>> {
    let phdr = unsafe { mapped_phdrs(ehdr) }.as_ptr();
    unsafe { ImageQuery::Phdr(phdr).find(api) }
}

enum ImageQuery<'a> {
    Phdr(*const ElfPhdr),
    Library {
        path: &'a Path,
        dev: u64,
        ino: u64,
        entry: &'a [u8],
    },
}

impl ImageQuery<'_> {
    /// The uniquely matching program headers must remain mapped for `'a`.
    unsafe fn find<'a>(&self, api: &HostApi) -> Result<NativeImage<'a>> {
        let mut found = None;
        visit_images(api.dl_iterate_phdr, |info| {
            let name = if info.dlpi_name.is_null() {
                c""
            } else {
                unsafe { CStr::from_ptr(info.dlpi_name) }
            };
            match *self {
                Self::Phdr(phdr) if info.dlpi_phdr.cast() != phdr => return false,
                Self::Library {
                    path,
                    dev,
                    ino,
                    entry,
                } if name.to_bytes() != path.as_bytes() => {
                    // A hard-link alias may be the mapping pinned by dlopen.
                    let (file, mapped_entry) = archive_entry(name.to_bytes());
                    if name.to_bytes().starts_with(b"/")
                        && entry == mapped_entry
                        && std::fs::metadata(file).is_ok_and(|m| (m.dev(), m.ino()) == (dev, ino))
                    {
                        found = Some(Err(metadata(
                            "opened Android library has a different mapped path",
                        )));
                        return true;
                    }
                    return false;
                }
                _ => {}
            }
            if found.is_some() {
                found = Some(Err(metadata(
                    "multiple Android mappings match the opened library",
                )));
                return true;
            }
            found = Some(Ok((
                name.to_owned(),
                info.dlpi_addr,
                info.dlpi_phdr,
                info.dlpi_phnum,
                info.dlpi_tls_modid,
            )));
            matches!(self, Self::Phdr(_))
        })?;
        let (name, base, phdr, count, tls_id) = found
            .transpose()?
            .ok_or_else(|| metadata("Android image missing from dl_iterate_phdr"))?;
        if phdr.is_null() || count == 0 {
            return Err(metadata("missing Android program headers"));
        }
        Ok(NativeImage {
            base: VmAddr::new(base as usize),
            name: Cow::Owned(name),
            phdrs: unsafe { core::slice::from_raw_parts(phdr.cast(), count as usize) },
            tls_id,
        })
    }
}

pub(super) fn current_tls(iterate: DlIteratePhdr, id: TlsModuleId) -> Option<NonNull<u8>> {
    let mut block = None;
    visit_images(iterate, |info| {
        if info.dlpi_tls_modid != id.get() {
            return false;
        }
        block = NonNull::new(info.dlpi_tls_data.cast());
        true
    })
    .ok()?;
    block
}

// Bionic's i386 entry takes the TLS index in EAX (regparm(1)).
#[cfg(target_arch = "x86")]
pub(super) unsafe extern "C" fn tls_get_addr(index: *const crate::tls::TlsIndex) -> *mut u8 {
    unsafe extern "C" {
        fn ___tls_get_addr();
    }
    let result;
    unsafe {
        core::arch::asm!(
            "call {entry}",
            entry = in(reg) ___tls_get_addr as *const (),
            inlateout("eax") index => result,
            clobber_abi("C"),
        );
    }
    result
}
