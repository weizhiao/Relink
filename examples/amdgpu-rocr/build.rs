use std::{env, path::PathBuf, process::Command};

fn main() {
    // Build only the freestanding kernel for AMDGPU. Keep host flags and
    // Cargo's target directory out of the nested build.
    println!("cargo:rerun-if-changed=kernel/lib.rs");
    println!("cargo:rerun-if-changed=kernel/Cargo.toml");
    println!("cargo:rerun-if-changed=kernel/Cargo.lock");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let status = Command::new("rustup")
        .args([
            "run",
            "nightly",
            "cargo",
            "build",
            "--locked",
            "--release",
            "-Zbuild-std=core",
            "--target",
            "amdgcn-amd-amdhsa",
            "--target-dir",
        ])
        .arg(out)
        .current_dir("kernel")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("SYSROOT")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", "-Ctarget-cpu=gfx942")
        .status()
        .expect("run nightly Cargo through rustup");
    assert!(status.success(), "AMDGPU kernel build failed");
}
