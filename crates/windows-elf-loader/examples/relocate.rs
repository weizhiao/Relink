use elf_loader::{AddressSpaceId, Domain};
use std::ffi::CStr;

use elf_loader::{
    image::{ModuleHandle, SyntheticModule, SyntheticSymbol},
    relocation::Relocator,
};
use windows_elf_loader::WinElfLoader;

fn main() {
    extern "sysv64" fn print(s: *const i8) {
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
    let liba = Relocator::new()
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\liba.so")
                .unwrap(),
        )
        .with_modules([host.clone()])
        .unwrap()
        .relocate()
        .unwrap();
    let libb = Relocator::new()
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\libb.so")
                .unwrap(),
        )
        .with_modules([host.clone(), ModuleHandle::from(&liba)])
        .unwrap()
        .relocate()
        .unwrap();
    let libc = Relocator::new()
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\libc.so")
                .unwrap(),
        )
        .with_modules([host.clone(), ModuleHandle::from(&libb)])
        .unwrap()
        .relocate()
        .unwrap();
    let f = unsafe { liba.require::<extern "sysv64" fn() -> i32>("a").unwrap() };
    assert!(f() == 1);
    let f = unsafe { libb.require::<extern "sysv64" fn() -> i32>("b").unwrap() };
    assert!(f() == 2);
    let f = unsafe { libc.require::<extern "sysv64" fn() -> i32>("c").unwrap() };
    assert!(f() == 3);
}
