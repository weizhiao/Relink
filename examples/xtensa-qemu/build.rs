use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=fixture.c");
    println!("cargo:rerun-if-env-changed=XTENSA_GCC");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let compiler = env::var_os("XTENSA_GCC").unwrap_or_else(|| "xtensa-esp32-elf-gcc".into());
    let status = Command::new(compiler)
        .args([
            "-shared",
            "-nostdlib",
            "-fPIC",
            "-O2",
            "-Wl,--hash-style=gnu",
            "fixture.c",
            "-o",
        ])
        .arg(out.join("plugin.so"))
        .status()
        .expect("run Xtensa C compiler");
    assert!(status.success(), "failed to build plugin.so");
}
