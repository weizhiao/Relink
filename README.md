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
  <strong>Fast · Customizable · no_std support</strong>
</p>

Relink is a Rust ELF loader and runtime linker for plugins, JITs, and custom runtimes. Take control of dependency resolution, symbol binding, memory layout, and the loading lifecycle.

[Quick start](#quick-start) · [Performance](#benchmarks) · [Platforms](#platform-support) · [Examples](https://github.com/weizhiao/Relink/blob/main/examples/README.md) · [API docs](https://docs.rs/elf_loader)

## Highlights

- **Flexible inputs:** load shared libraries, executables, and relocatable objects (`.o` / `.ko`) from files or memory.
- **Control over linking:** customize dependency resolution, symbol scopes, and relocation; observe or intervene in loading through observers.
- **Fit your runtime:** `no_std` support with replaceable mmap and memory-access backends for kernels, embedded systems, or remote memory.

## Benchmarks

Across the 10 system libraries in this run, Relink used **6–33% less load time in
9 libraries**, with PCRE2 about 0.3% slower, compared with `libloading` 0.9.0 (glibc).
Symbol-hit time was **about one-third** of `libloading` across all 10 libraries.
Figures show means and 95% confidence intervals; lower is better.

**Load & teardown · µs**

![Relink and libloading load and teardown times](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/load-teardown.svg)

Teardown times are similar overall. Context creation/destruction and host imports are outside timing.

**Symbol lookup · ns**

![Relink and libloading symbol lookup hit and miss times](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/symbol-lookup.svg)

Symbol lookup compares public APIs: Relink searches root exports, while `dlsym` may also
search dependencies. Misses include each API's error handling.

Reproduce with `taskset -c 2 bash ci/bench.sh`. See the [benchmark guide](https://github.com/weizhiao/Relink/blob/main/benches/README.md)
for dependencies and measurement scope.

**Transparent Huge Page Optimization**

Compared with `libloading` (glibc), Relink with `ThpPolicy::Collapse` reduced mean execution time
by **4.49% for Clang** (482.7 to 461.0 ms) and **2.35% for LLVM** (827.8 to 808.3 ms).
Both workloads also recorded about **99.95% fewer instruction TLB misses**.

![Clang and LLVM execution time and instruction TLB misses for Relink, Relink with THP, and libloading (glibc)](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/thp-execution.svg)

Execution shows means and 95% confidence intervals, excluding loading, page
collapse, setup and validation. iTLB counts cover the whole user-mode worker,
including those stages, and show means of two runs. Lower is better.

Tested on 2026-11-07 at `e5a5b92`: Ryzen 9 7945HX, Linux 7.0.11 x86_64,
glibc 2.43 and Rust 1.96.0; pinned to CPU 2 with a warm file cache.
See the [benchmark guide](https://github.com/weizhiao/Relink/blob/main/benches/README.md#thp-figure)
for sampling settings, THP configuration, memory costs and reproduction steps.

## Quick Start

```toml
[dependencies]
elf_loader = "0.19.1"
```

Load a shared library, call a function, then release its modules. First
[build the example library](https://github.com/weizhiao/Relink/blob/main/examples/README.md#build-the-example-library), then run
from the repository root. You can also run `cargo run --example linker_load` directly.

```rust
use elf_loader::{LinkContext, Linker, input::PathBuf, linker::SearchPathResolver};
use std::ffi::c_int;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut context = LinkContext::for_process();
    let loaded = Linker::new()
        .with_resolver(SearchPathResolver::new())
        .run()
        .load(&mut context, PathBuf::from("target/example-library/libexample.so"))?;

    // SAFETY: example.c defines int example_add(int, int).
    unsafe {
        let add = context.module(loaded.root())?
            .get::<unsafe extern "C" fn(c_int, c_int) -> c_int>("example_add")?
            .ok_or("missing example_add")?;
        assert_eq!(add(2, 3), 5);
    }
    drop(loaded.release(&mut context)?);
    Ok(())
}
```

More examples: [memory loading](https://github.com/weizhiao/Relink/blob/main/examples/load_from_memory.rs) · [object files](https://github.com/weizhiao/Relink/blob/main/examples/load_object.rs) · [host imports](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs).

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

Object loading covers code and data references, including calls between objects. Object-file TLS relocations are currently unsupported.

Native Xtensa execution is tested on ESP32 (windowed ABI) in QEMU. Bare-metal
applications supply a `TlsResolver` for their thread storage. [ESP32 example](examples/xtensa-qemu)

## Feature Flags

The default `full` set enables `std`, `object`, and `lazy-binding`. For a minimal hosted build:

```toml
elf_loader = { version = "0.19.1", default-features = false, features = ["std"] }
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
