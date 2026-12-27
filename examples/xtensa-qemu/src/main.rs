#![no_std]
#![no_main]

use core::ptr::addr_of_mut;
use elf_loader::{
    AddressSpaceId, Domain, Loader, Relocator, input::ElfBinary, memory::VmAddr, os::FixedMmap,
};
use esp_backtrace as _;
use esp_println::println;

const PLUGIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/plugin.so"));
const CAPACITY: usize = 8 * 1024;
const EXEC_ALIAS_OFFSET: usize = 0x14_0000;

#[repr(C, align(4096))]
struct ImageMemory([u8; CAPACITY]);

#[esp_hal::ram(unstable(rtc_fast))]
static mut IMAGE_MEMORY: ImageMemory = ImageMemory([0; CAPACITY]);

fn plugin_memory() -> FixedMmap {
    let host = VmAddr::from_ptr(addr_of_mut!(IMAGE_MEMORY));
    let addr = VmAddr::new(host.get() + EXEC_ALIAS_OFFSET);

    // SAFETY: The plugin has exclusive use of both aliases of this RTC Fast Memory buffer.
    unsafe { FixedMmap::new(addr, host, CAPACITY) }
}

#[esp_hal::main]
fn main() -> ! {
    let _peripherals = esp_hal::init(esp_hal::Config::default());
    esp_alloc::heap_allocator!(size: 128 * 1024);

    let raw = Loader::new()
        .with_mmap(plugin_memory())
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load_dynamic(ElfBinary::new("plugin.so", PLUGIN))
        .expect("load plugin");
    // SAFETY: build.rs compiles fixture.c for the ESP32 ABI without external libraries.
    let plugin = unsafe { Relocator::new().run(raw).relocate() }.expect("relocate plugin");

    // SAFETY: fixture.c exports unsigned fibonacci(unsigned) for all u32 inputs.
    let value = unsafe {
        let fibonacci = plugin
            .require::<unsafe extern "C" fn(u32) -> u32>("fibonacci")
            .expect("plugin exports fibonacci");
        fibonacci(10)
    };
    println!("fibonacci(10) = {value}");
    esp_hal::system::software_reset()
}
