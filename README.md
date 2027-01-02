# Relink: Rust ELF Loader and Runtime Linker

<p align="center">
  <img src="https://raw.githubusercontent.com/weizhiao/Relink/main/docs/assets/logo.svg" width="500" alt="Relink">
</p>

<p align="center">
  <a href="https://crates.io/crates/elf_loader"><img src="https://img.shields.io/crates/v/elf_loader.svg" alt="Crates.io"></a>
  <a href="https://crates.io/crates/elf_loader"><img src="https://img.shields.io/crates/d/elf_loader.svg" alt="Crates.io downloads"></a>
  <a href="https://docs.rs/elf_loader"><img src="https://docs.rs/elf_loader/badge.svg" alt="Docs.rs"></a>
  <img src="https://img.shields.io/badge/rust-1.93.0%2B-blue.svg" alt="Minimum supported Rust version">
  <a href="https://github.com/weizhiao/Relink/actions/workflows/rust.yml"><img src="https://github.com/weizhiao/Relink/actions/workflows/rust.yml/badge.svg" alt="Build status"></a>
  <img src="https://img.shields.io/crates/l/elf_loader.svg" alt="MIT/Apache-2.0 license">
</p>

<p align="center">
  <a href="https://github.com/weizhiao/Relink/blob/main/README.md">English</a> | <a href="https://github.com/weizhiao/Relink/blob/main/README_zh.md">简体中文</a>
</p>

<p align="center">
  <strong>High Performance · Cross-Architecture · no_std</strong>
</p>

Relink is a Rust ELF loader and runtime linker for plugins, JITs, and custom runtimes.
You choose where to map each image and which modules supply its symbols.

[Quick start](#quick-start) · [Benchmarks](#benchmarks) · [Platforms](#platform-support) · [Examples](https://github.com/weizhiao/Relink/blob/main/examples/README.md) · [API docs](https://docs.rs/elf_loader)

## Highlights

- **Load from files or memory** — Work with shared libraries, executables, and relocatable objects (`.o` / `.ko`).
- **Control runtime linking** — Choose dependency search paths and symbol scopes. Use lazy binding, TLS, and versioned symbols.
- **Load across architectures** — Relocate an image for another target, even when its runtime address differs from the host buffer address.
- **Run on bare metal** — Supply a memory backend for a `no_std` kernel or firmware. Use observers to customize loading and relocation.
- **Tune large workloads** — Enable transparent huge pages on Linux to reduce instruction TLB misses. See the [benchmarks](#benchmarks).

## Quick Start

On Linux with Rust and a native C compiler (`cc`), run this command from the root of a [Relink checkout](https://github.com/weizhiao/Relink) on `main`.

```sh
sh examples/run.sh
```

The script builds `libexample.so` and runs [`linker_load`](https://github.com/weizhiao/Relink/blob/main/examples/linker_load.rs). Look for `example_add(2, 3) = 5` in the output.

To use Relink in your own project, add this dependency to `Cargo.toml`.

```toml
[dependencies]
elf_loader = "0.20.0"
```

This example loads the library built above, calls an export, and releases the module lease.
Adjust the path and function signature for your library. Only load trusted libraries and dependencies that match the host ABI.

```rust
use elf_loader::{LinkContext, Linker, input::PathBuf};
use std::ffi::c_int;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut context = LinkContext::for_process();
    let path = PathBuf::from("target/example-library/libexample.so");
    // SAFETY: We built libexample.so from example.c for the host ABI with -nostdlib.
    let lease = unsafe { Linker::new().run().load(&mut context, path)? }.lease;

    // SAFETY: example.c defines int example_add(int, int).
    unsafe {
        let add = context.module(lease.id())?
            .require::<unsafe extern "C" fn(c_int, c_int) -> c_int>("example_add")?;
        assert_eq!(add(2, 3), 5);
    }
    context.release(lease)?;
    Ok(())
}
```

[Load from memory](https://github.com/weizhiao/Relink/blob/main/examples/load_from_memory.rs) · [Link object files](https://github.com/weizhiao/Relink/blob/main/examples/load_object.rs) · [Import host symbols](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs)

## Benchmarks

With a warm file cache on Linux x86_64, Relink took **6.1–41.1% less time** to load each of 10 system libraries than `libloading` 0.9.1 (glibc). The geometric mean weights each library equally.

| Operation | Geometric mean speedup | Time reduction |
| --- | ---: | ---: |
| Load | **1.25×** | 20.0% |
| Teardown | 1.01× | 0.9% |
| Symbol hit | **3.21×** | 68.8% |
| Symbol miss | **19.33×** | 94.8% |

Load and teardown timings exclude context creation, context destruction, and host imports. Relink looks up symbols in the root library, while `dlsym` may also search dependencies. Misses include each API's error handling.

<details>
<summary>Per-library charts and test environment</summary>

We tested commit `34e4028` on 2026-12-27 using a Ryzen 9 7945HX, Linux 7.0.11 x86_64,
glibc 2.43 and Rust 1.96.0. All runs used CPU 2 and a warm file cache.

The charts show per-library means and 95% confidence intervals. Lower is better.

**Load & teardown · µs**

![Relink and libloading load and teardown times](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/load-teardown.svg)

**Symbol lookup · ns**

![Relink and libloading symbol lookup hit and miss times](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/symbol-lookup.svg)

Reproduce with `taskset -c 2 bash ci/bench.sh`. See the [benchmark guide](https://github.com/weizhiao/Relink/blob/main/benches/README.md)
for dependencies and measurement scope.

</details>

<details>
<summary>Transparent huge pages and execution time for Clang and LLVM</summary>

Compared with `libloading` (glibc), Relink with `ThpPolicy::Collapse` reduced mean execution time
by **4.96% for Clang** (480.2 to 456.4 ms) and **1.22% for LLVM** (801.6 to 791.8 ms).
Instruction TLB misses fell by **99.97% for Clang** and **99.96% for LLVM**.

![Clang and LLVM execution time and instruction TLB misses for Relink, Relink with THP, and libloading (glibc)](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/thp-execution.svg)

Execution shows means and 95% confidence intervals, excluding loading, page
collapse, setup, validation and teardown. iTLB counts cover the whole user-mode worker,
including those stages, and show means of two runs. Lower is better.

See the [benchmark guide](https://github.com/weizhiao/Relink/blob/main/benches/README.md#thp-figure)
for sampling settings, THP configuration, memory costs and reproduction steps.

</details>

## Platform Support

| Instruction set | Dynamic libraries / executables | `.o` / `ET_REL` |
| --- | --- | --- |
| `x86_64` | ✅ | ✅ |
| `x86` | ✅ | ✅ |
| `aarch64` | ✅ | ✅ |
| `arm` | ✅ | ✅ |
| `riscv64` | ✅ | ✅ |
| `riscv32` | ✅ | ✅ |
| `loongarch64` | ✅ | ✅ |
| `xtensa` | ✅ | ✅ |
| `amdgpu` (`main`) | ✅ | — |
| `cuda` (`main`) | ✅ | — |

**On `main`** — GPU support, `mapping_layout()` and the custom target API below are newer than `0.20.0`.

To add a target in your own crate, implement [`RelocationArch`](https://github.com/weizhiao/Relink/blob/main/src/relocation/traits.rs)
and select it with `Loader::with_arch` or `Linker::with_arch`. On hosts without a native backend,
use `Domain::new` with an explicit target.

`AmdGpuArch` loads and relocates HSA code objects (`.hsaco`, ELF64, `ET_DYN`).
The [ROCr example](https://github.com/weizhiao/Relink/tree/main/examples/amdgpu-rocr)
uploads the image and dispatches a kernel on a simulated `gfx942`.

`arch::cuda::Cubin` loads linked NVIDIA CUBINs (ELF64, `ET_EXEC`) on little-endian 64-bit hosts.
Use `parse_with_alignment()` when the device requires stricter section alignment than the ELF specifies.
Use `mapping_layout()` to size a device allocation and `relocate()` to relocate the module
in a host buffer for that GPU address. The runtime uploads it once and launches kernels
by their entry addresses. PTX compilation and fatbinary selection stay with the runtime.

Object loading covers code and data references, including calls between objects. Object-file TLS relocations are currently unsupported.

Native Xtensa execution is tested on ESP32 (windowed ABI) in QEMU. Bare-metal
applications supply a `TlsResolver` for their thread storage. [ESP32 example](https://github.com/weizhiao/Relink/tree/main/examples/xtensa-qemu)

## Feature Flags

The default `full` set enables `std`, `object`, and `lazy-binding`. For a minimal hosted build:

```toml
elf_loader = { version = "0.20.0", default-features = false, features = ["std"] }
```

<details>
<summary>All feature flags</summary>

| Feature | Default | Purpose |
| --- | --- | --- |
| `std` | Yes | Enable standard-library integration and default thread storage; use native platform services on Linux/Android and enable `host::HostApi::open` on Linux with glibc or musl and on Android API 30+ |
| `lazy-binding` | Yes | Enable the built-in native PLT/GOT lazy binder |
| `object` | Yes | Enable relocatable object (`ET_REL`) loading and `LoaderRun::load_object()` |
| `version` | No | Enable version-aware symbol lookup such as `get_version()` |
| `log` | No | Enable `log` integration for loader and relocation diagnostics |
| `portable-atomic` | No | Support targets without native pointer-sized atomics |
| `use-syscall` | No | Use the Linux syscall backend; incompatible with `std` |
| `full` | Yes | Convenience bundle: `lazy-binding`, `object`, `std` |

</details>

TLS is configured through a resolver, without a feature flag. Host libraries require
explicit imports; see the [example](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs).

The default TLS resolver requires `std` on Linux/Android, including for static TLS
and custom providers. Other targets and `no_std` builds need a custom resolver.
See the [TLS API](https://docs.rs/elf_loader/latest/elf_loader/tls/index.html) for
thread cleanup and pointer-lifetime requirements.
For `use-syscall`, disable default features and do not enable `std`.

## Contributing

Report problems in [Issues](https://github.com/weizhiao/Relink/issues), or follow the
[contribution guide](https://github.com/weizhiao/Relink/blob/main/CONTRIBUTING.md) to submit improvements.

## License

Dual-licensed under [MIT](https://github.com/weizhiao/Relink/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/weizhiao/Relink/blob/main/LICENSE-APACHE).

## Contributors

<a href="https://github.com/weizhiao/Relink/graphs/contributors">
  <img src="https://contributors-img.web.app/image?repo=weizhiao/Relink" alt="Project contributors">
</a>
