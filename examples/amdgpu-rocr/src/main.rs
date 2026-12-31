use elf_loader::{
    AddressSpaceId, Domain, Loader, Relocator,
    arch::amdgpu::AmdGpuArch,
    image::{LoadedElf, Module, SymbolLookup},
    input::ElfBinary,
    memory::VmAddr,
    os::{FixedMmap, PageSize},
    runtime::NativeCodeExecutor,
};
use redline_rocr::{GpuSelector, Runtime, load_symbols};

mod rocr;

const KERNEL: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/amdgcn-amd-amdhsa/release/gemm.elf"
));

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let domain = Domain::new(AddressSpaceId::new(), NativeCodeExecutor::default());
    let loader = Loader::new().with_arch::<AmdGpuArch>();
    let scanned = loader
        .run(domain.clone())
        .scan(ElfBinary::new("gemm.elf", KERNEL))?;

    let layout = scanned.mapping_layout(PageSize::Base)?;

    let symbols = load_symbols()?;
    let runtime = Runtime::initialize(symbols.clone())?;
    let gpu = runtime.select_gpu(GpuSelector::NameContains("gfx942"))?;
    let mut code = rocr::Code::allocate(&symbols, &gpu, layout.len)?;
    let device_addr = VmAddr::from_ptr(code.address());
    if !layout.is_aligned(device_addr) {
        return Err("ROCr allocation does not meet ELF alignment requirements".into());
    }

    let mut staging = vec![0u8; layout.len + PageSize::BASE_BYTES - 1];
    let offset = staging.as_ptr().align_offset(PageSize::BASE_BYTES);
    let host = &mut staging[offset..offset + layout.len];
    let host_addr = VmAddr::from_ptr(host.as_mut_ptr());
    // Both page-aligned buffers outlive the module. Upload before dispatch.
    let mapper = unsafe { FixedMmap::new(device_addr, host_addr, layout.len) };
    let raw = loader.with_mmap(mapper).run(domain).load_scanned(scanned)?;

    // The embedded kernel has no imports, constructors or host callbacks.
    let LoadedElf::Dynamic(module) = (unsafe { Relocator::new().run(raw).relocate()? }) else {
        return Err("expected a dynamic code object".into());
    };
    let symbol = module
        .exports()
        .lookup(&mut SymbolLookup::new(b"gemm.kd"))
        .ok_or("missing kernel descriptor")?;
    let descriptor = unsafe { module.resolve_symbol(symbol)? }.get();
    println!("gemm.kd = {descriptor:#x}");

    // This self-contained image has no finalizers or external providers.
    drop(module);
    code.upload(host)?;

    // Keep the uploaded image alive until dispatch completes.
    unsafe { rocr::gemm(&gpu, descriptor as u64)? };
    Ok(())
}
