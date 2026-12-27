use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};
use std::ffi::c_int;

const OBJECT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/target/example-library/example.o"
);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let raw = Loader::new()
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load_object(OBJECT)?;
    // SAFETY: example.o targets the host ABI and needs no external symbols.
    let object = unsafe { Relocator::new().run(raw).relocate() }?;

    // SAFETY: examples/library/example.c defines int example_add(int, int).
    let value = unsafe {
        let add = object.require::<unsafe extern "C" fn(c_int, c_int) -> c_int>("example_add")?;
        add(2, 3)
    };
    println!("example_add(2, 3) = {value}");
    Ok(())
}
