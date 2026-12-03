//! Import the process's own startup objects through its native loader.
#![cfg(all(relink_host, not(target_feature = "crt-static")))]

use elf_loader::{
    AddressSpaceId, Domain,
    host::HostApi,
    image::{Module, ModuleHandle},
    memory::VmAddr,
    tls::DefaultTlsResolver,
};

#[test]
fn startup_modules() -> elf_loader::Result<()> {
    let domain = Domain::native(AddressSpaceId::PROCESS).with_tls(DefaultTlsResolver::new())?;
    // This test runs in its own process with a stable native link map.
    #[cfg(target_os = "linux")]
    let api = unsafe { HostApi::discover() }?;
    #[cfg(target_os = "android")]
    let api = HostApi::default();
    let main = unsafe { api.open_main(&domain) }?;
    assert!(
        main.memory()
            .host_ptr_range(VmAddr::from_ptr(startup_modules as *const ()), 1)
            .is_some()
    );
    #[cfg(target_env = "gnu")]
    let name = "libm.so.6";
    #[cfg(target_env = "musl")]
    let name = "libc.so";
    #[cfg(target_os = "android")]
    let name = "libm.so";
    let module = unsafe { api.open(&domain, name) }?;
    let path = module.search().path().as_path();
    assert!(path.as_bytes().contains(&b'/'));
    let reopened = unsafe { api.open(&domain, path) }?;
    assert_eq!(
        ModuleHandle::from(module).source_id(),
        ModuleHandle::from(reopened).source_id()
    );

    let header = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) } as usize;
    let Some(vdso) = unsafe { api.open_vdso(&domain) }? else {
        assert_eq!(header, 0);
        return Ok(());
    };
    let vdso: &dyn Module = &vdso;
    assert!(
        vdso.memory()
            .host_ptr_range(VmAddr::new(header), 1)
            .is_some()
    );
    #[cfg(target_arch = "x86_64")]
    {
        type ClockGetTime =
            unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int;
        let clock = unsafe { vdso.get::<ClockGetTime>("__vdso_clock_gettime") }?.unwrap();
        let mut ts = core::mem::MaybeUninit::uninit();
        assert_eq!(unsafe { clock(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) }, 0);
    }
    Ok(())
}

#[cfg(target_os = "android")]
#[test]
fn android_library() -> elf_loader::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let domain = Domain::native(AddressSpaceId::PROCESS).with_tls(DefaultTlsResolver::new())?;
    let api = HostApi::default();
    let path =
        std::fs::canonicalize("libcounter.so").expect("build fixtures/android_host.py first");
    let open = |path: &std::path::Path| unsafe { api.open(&domain, path) }.map(ModuleHandle::from);
    let module = open(std::path::Path::new("./libcounter.so"))?;
    assert_eq!(module.source_id(), open(&path)?.source_id());
    let apk = open(std::path::Path::new("counter.apk!/lib/libcounter.so"))?;
    assert_ne!(module.source_id(), apk.source_id());
    assert_eq!(module.search().name(), apk.search().name());
    // Both images have this SONAME; bionic selects the first one loaded.
    assert_eq!(
        open(std::path::Path::new("librelink-counter.so.1"))?.source_id(),
        module.source_id()
    );

    let increment = unsafe { module.get::<extern "C" fn() -> i32>("increment") }?.unwrap();
    let counter = || unsafe { *module.get::<*mut i32>("counter").unwrap().unwrap() };
    let id = module.tls().unwrap().mod_id();
    assert_eq!(unsafe { *counter() }, 7);
    assert_eq!(increment(), 8);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                assert!(DefaultTlsResolver::get_ptr_if_allocated(id).is_none());
                assert_eq!(increment(), 8);
                assert!(DefaultTlsResolver::get_ptr_if_allocated(id).is_some());
                assert_eq!(unsafe { *counter() }, 8);
            })
            .join()
            .unwrap();
    });
    assert_eq!(unsafe { *counter() }, 8);
    assert_eq!(unsafe { **apk.get::<*mut i32>("counter")?.unwrap() }, 7);

    let duplicate = unsafe {
        let force = module
            .get::<unsafe extern "C" fn(*const libc::c_char) -> *mut libc::c_void>(
                "open_another_copy",
            )?
            .unwrap();
        force(CString::new(path.as_os_str().as_bytes()).unwrap().as_ptr())
    };
    assert!(!duplicate.is_null());
    let rejected = open(&path).err().expect("duplicate path must be ambiguous");
    assert!(
        rejected.to_string().contains("multiple Android mappings"),
        "{rejected}"
    );
    unsafe { libc::dlclose(duplicate) };
    assert_eq!(open(&path)?.source_id(), module.source_id());
    Ok(())
}
