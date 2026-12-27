use elf_loader::{AddressSpaceId, Domain};
use elf_loader::{
    image::{SyntheticModule, SyntheticSymbol},
    relocation::Relocator,
};
use std::ffi::CStr;
use windows_elf_loader::WinElfLoader;

fn main() {
    unsafe extern "sysv64" fn print(s: *const i8) {
        // SAFETY: The bundled libraries pass a NUL-terminated string valid for this call.
        let s = unsafe { CStr::from_ptr(s).to_str().unwrap() };
        println!("{}", s);
    }
    let host = SyntheticModule::new(
        &Domain::native(AddressSpaceId::PROCESS)
            .with_tls(elf_loader::tls::DefaultTlsResolver::new())
            .unwrap(),
        "__host",
        [SyntheticSymbol::function(c"print", print as *const ())],
    );
    let mut loader: WinElfLoader = WinElfLoader::new();
    let relocator = Relocator::new();
    let liba = relocator
        .run(
            loader
                .load_file(r".\crates\windows-elf-loader\example_dylib\liba.so")
                .unwrap(),
        )
        .with_modules([host])
        .unwrap();
    // SAFETY: The bundled x86-64 ELF library calls print with the System V ABI.
    let liba = unsafe { liba.relocate() }.unwrap();

    // SAFETY: liba exports int a(void) with the System V ABI.
    let value = unsafe {
        let a = liba
            .require::<unsafe extern "sysv64" fn() -> i32>("a")
            .unwrap();
        a()
    };
    println!("{value}");
}
