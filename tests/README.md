# End-to-end tests

On Linux with glibc, run `cargo test --locked --features version` with a C
compiler, `libz.so.1`, and `libexpat.so.1` installed. Set `CC` to select the
fixture compiler when cross-compiling.

| Test target | Public interfaces | Observable result |
| --- | --- | --- |
| [modules](modules.rs) | `KeyResolver`, `SyntheticModule`, `get_version` | Retry a plugin after a missing dependency. Its code calls a host function and reads the default version of a host variable. An explicit lookup reads the older value. |
| [modules](modules.rs) | `DsoBuilder`, `Loader::with_arch`, `AllocMmap` | Generate an i386 shared object in memory and read an exported revision string on the test host. This case also runs with `--no-default-features`. |
| [runtime](runtime.rs) | `Linker`, `LinkContext::insert`, `module_loader` | Load independent plugin instances in two contexts. Share an externally relocated image while each context finalizes its own plugin. |
| [runtime](runtime.rs) | `DefaultTlsResolver`, object loading and relocation | Two threads modify independent counters. One `.o` calls a function in another and reads data set by its constructor. |
| [runtime](runtime.rs) | Object symbols and native lifecycle | An x86-64 object exports an absolute symbol and reads its input GOT. A shared library receives startup arguments and records the order of its destructors. |
| [runtime](runtime.rs) | `LoaderRun::scan`, `load_scanned`, `RawElf::interp` | Scanning and loading preserve the same non-UTF-8 interpreter path. |
| [extensions](extensions.rs) | `ElfBinary`, relocation observers, `defer_init`, lazy binding | Observe a constructor's result before and after initialization and bind a late host callback. |
| [real_libraries](real_libraries.rs) | Host imports, loader cache, typed symbol lookup | Relink and glibc open the same zlib and Expat files and return the expected CRC-32 and XML parse results. |

The [mini-loader](../crates/mini-loader) exercises process startup in CI. The
[Xtensa example](../examples/xtensa-qemu) calls a plugin through a custom memory
mapping in QEMU. The [benchmarks](../benches/README.md) measure huge-page policy.

## Android host imports

Build the `host` test binary for the device ABI with an Android NDK API 30+
clang driver. Use the same driver to build the fixture:

```sh
python3 tests/fixtures/android_host.py "$CC" target/android-host-fixtures
```

Copy the test binary, `libcounter.so`, and `counter.apk` to one directory
on the device, then run the binary from that directory. The tests exercise
the main executable, vDSO, APK imports, duplicate mappings, and native TLS
access on two threads.
