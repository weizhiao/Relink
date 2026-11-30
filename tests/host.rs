//! Import the process's own startup objects through its native loader.
#![cfg(all(
    feature = "std",
    target_os = "linux",
    any(target_env = "gnu", target_env = "musl"),
    not(target_feature = "crt-static")
))]

use elf_loader::{
    AddressSpaceId, Domain, host::HostApi, image::Module, memory::VmAddr, tls::DefaultTlsResolver,
};

#[test]
fn startup_modules() -> elf_loader::Result<()> {
    let domain = Domain::native(AddressSpaceId::PROCESS).with_tls(DefaultTlsResolver::new())?;
    // This test runs in its own process with a stable native link map.
    let api = unsafe { HostApi::discover() }?;
    let main = unsafe { api.open_main(&domain) }?;
    assert!(
        main.memory()
            .host_ptr_range(VmAddr::from_ptr(startup_modules as *const ()), 1)
            .is_some()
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
