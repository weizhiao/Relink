use elf_loader::{AddressSpaceId, Domain, Loader};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: load_exec <ELF executable>")?;
    let exec = Loader::new()
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load(path)?;

    println!("Loaded executable: {}", exec.name().escape_ascii());
    match exec.entry() {
        Some(entry) => println!("Entry point: {entry}"),
        None => println!("No entry point"),
    }
    println!("Base address: {}", exec.base());
    Ok(())
}
