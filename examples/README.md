# Examples

Run commands from the repository root.

## Build the example library

On Linux, run [`run.sh`](run.sh) with Rust and a native C compiler (`cc` or
`$CC`). It builds [`library/example.c`](library/example.c) as both `example.o`
and `libexample.so`, then runs `linker_load` by default.

```sh
sh examples/run.sh
```

## Run

To build and run a different basic example, pass its name to the script, e.g.
`sh examples/run.sh load_object`. Once built, the files in `target/example-library`
can be reused directly with Cargo.

```sh
cargo run --example load_dylib
cargo run --example load_from_memory
cargo run --example load_object
cargo run --example linker_load
cargo run --example observer
```

`load_object` requires `object` (enabled by default).
Function calls print `example_add(2, 3) = 5` or `example_value() = 7`.

## Host imports

`host_import` loads system zlib through Relink using host libc. It requires
Linux/glibc, `std` (enabled by default), `version`, `libz.so.1`, and
`/etc/ld.so.cache`:

```sh
cargo run --example host_import --features version
```

An optional path after `--` overrides the cached zlib. Use only a trusted,
ABI-compatible build and trusted dependencies.

## Other examples

- `cargo run --example load_exec -- /path/to/program`: map an ELF executable and
  inspect its entry point without executing it.
- `load_bench`: see [`benches/README.md`](../benches/README.md) for timing commands.
- [`amdgpu-rocr`](amdgpu-rocr) (unreleased, `main`) loads a GPU kernel and dispatches it with ROCr.
- [`xtensa-qemu`](xtensa-qemu): standalone cross-target example and setup.
