use elf_loader::{AddressSpaceId, Domain};
use std::ffi::CStr;

use elf_loader::{
    image::{ModuleHandle, SyntheticModule, SyntheticSymbol},
    relocation::Relocator,
};
use windows_elf_loader::WinElfLoader;

fn main() {
    unsafe extern "sysv64" fn print(s: *const i8) {
        // SAFETY: The bundled libraries pass a NUL-terminated string valid for this call.
        let s = unsafe { CStr::from_ptr(s).to_str().unwrap() };
        println!("{}", s);
    }

    let host = ModuleHandle::from(SyntheticModule::new(
        &Domain::native(AddressSpaceId::PROCESS)
            .with_tls(elf_loader::tls::DefaultTlsResolver::new())
            .unwrap(),
        "__host",
        [SyntheticSymbol::function(c"print", print as *const ())],
    ));
    let mut loader = WinElfLoader::new();
    let relocator = Relocator::new();
    let liba = relocator
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\liba.so")
                .unwrap(),
        )
        .with_modules([host.clone()])
        .unwrap();
    // SAFETY: The bundled x86-64 ELF library calls print with the System V ABI.
    let liba = unsafe { liba.relocate() }.unwrap();
    let libb = relocator
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\libb.so")
                .unwrap(),
        )
        .with_modules([host.clone(), ModuleHandle::from(&liba)])
        .unwrap();
    // SAFETY: libb uses the same ABI and its scope retains the host and liba.
    let libb = unsafe { libb.relocate() }.unwrap();
    let libc = relocator
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\libc.so")
                .unwrap(),
        )
        .with_modules([host.clone(), ModuleHandle::from(&libb)])
        .unwrap();
    // SAFETY: libc uses the same ABI and its scope retains the host and libb.
    let libc = unsafe { libc.relocate() }.unwrap();

    type Entry = unsafe extern "sysv64" fn() -> i32;
    // SAFETY: Each library exports its entry as int(void) using the System V ABI.
    // All three remain loaded for the calls.
    unsafe {
        let a = liba.require::<Entry>("a").unwrap();
        assert_eq!(a(), 1);
        let b = libb.require::<Entry>("b").unwrap();
        assert_eq!(b(), 2);
        let c = libc.require::<Entry>("c").unwrap();
        assert_eq!(c(), 3);
    }
}
