# FP32 matrix multiplication on AMDGPU with Relink and ROCr

This Rust example multiplies a 9×8 matrix by an 8×10 matrix on a simulated
`gfx942` GPU. Each work-item computes one output element. Four 8×8 workgroups
cover the 9×10 result, with a bounds check for the extra work-items.

- [build.rs](build.rs) compiles the [kernel](kernel/lib.rs) for
  `amdgcn-amd-amdhsa` with nightly Rust for the host to embed as `gemm.elf`.
- [main.rs](src/main.rs) uses `mapping_layout()` to size the GPU allocation,
  relocates the host copy with `FixedMmap`, and resolves the `gemm.kd` descriptor.
- [rocr.rs](src/rocr.rs) uses [redline-rocr](https://github.com/warpfront/redline/tree/c4f12eb4647790a10161637110dbfa04682cf0e2/crates/redline-rocr)
  for device memory, AQL submission and completion. Relink handles ELF loading.

The launch passes three device pointers followed by `m`, `n` and `k` as
32-bit integers. This kernel uses no private or group memory. Update the
launch metadata in `src/rocr.rs` if you change the kernel ABI. Direct dispatch
using the descriptor address has only been verified in the simulator.

## Run with rocjitsu

Use a 64-bit Linux host with rustup and Cargo. The host loads
`libhsa-runtime64.so` dynamically. The pinned Redline revision works with
ROCr 7.1. Make sure ROCr and rocjitsu shared libraries are on the dynamic
linker's search path.

From this directory, set `ROCJITSU_SRC` to the
[rocjitsu source directory](https://github.com/ROCm/rocm-systems/tree/develop/emulation/rocjitsu)
and put the built `rocjitsu` executable on `PATH`.

```sh
rustup toolchain install nightly --profile minimal --component rust-src
cargo build --locked
rocjitsu --config "$ROCJITSU_SRC/configs/gfx942_cdna3_kmd.json" -- \
    ./target/debug/amdgpu-rocr
```

The program prints the device address of `gemm.kd` and the output matrix.
The first row is `[1, 10, 5, -14, 2, 4, -8, 1, 10, 5]`.
