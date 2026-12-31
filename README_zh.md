# Relink：Rust ELF 加载器与运行时链接器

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
  <strong>高性能 · 可定制 · 支持 no_std</strong>
</p>

Relink 是用 Rust 编写的 ELF 加载器与运行时链接器，面向插件、JIT 和自定义运行时。你可以自主控制依赖解析、符号绑定、内存布局与加载生命周期。

[快速开始](#快速开始) · [性能数据](#基准测试) · [平台支持](#平台支持) · [运行示例](https://github.com/weizhiao/Relink/blob/main/examples/README.md) · [API 文档](https://docs.rs/elf_loader)

## 核心能力

- **多种输入**：从文件或内存加载共享库、可执行文件与可重定位目标文件（`.o` / `.ko`）。
- **链接策略可控**：自定义依赖解析、符号作用域和重定位，通过 observer 跟踪或干预加载过程。
- **适配你的运行时**：支持 `no_std`，可替换 mmap 与内存访问后端，接入内核、嵌入式或远程内存。

## 基准测试

本次测试中，Relink 加载 10 个系统库的耗时均低于 `libloading` 0.9.1（glibc），各库降幅为 **6.1%–41.1%**。
下表以 `libloading` 为基准，对各库的加速比取等权几何平均。

| 操作 | 几何平均加速比 | 耗时降幅 |
| --- | ---: | ---: |
| 加载 | **1.25×** | 20.0% |
| 卸载 | 1.01× | 0.9% |
| 符号命中 | **3.21×** | 68.8% |
| 符号未命中 | **19.33×** | 94.8% |

图中展示各库的平均耗时和 95% 置信区间，耗时越短越好。

**加载与卸载 · µs**

![Relink 与 libloading 的加载和卸载耗时对比](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/load-teardown.svg)

计时不含上下文的创建、销毁和宿主模块的导入。

**符号查找 · ns**

![Relink 与 libloading 的符号命中和未命中耗时对比](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/symbol-lookup.svg)

符号查找测试使用两者的公开 API。Relink 搜索根库导出的符号，`dlsym` 还可能搜索依赖库。未命中耗时包含各自的错误处理成本。

运行 `taskset -c 2 bash ci/bench.sh` 即可复现。依赖与测量口径见[基准指南](https://github.com/weizhiao/Relink/blob/main/benches/README.md)。

**透明大页优化**

与 `libloading`（glibc）相比，Relink 启用 `ThpPolicy::Collapse` 后，
Clang 的平均执行耗时从 480.2 ms 降至 456.4 ms，**缩短 4.96%**。
LLVM 的平均执行耗时从 801.6 ms 降至 791.8 ms，**缩短 1.22%**。
两项负载的指令 TLB 未命中次数分别减少 **99.97%** 和 **99.96%**。

![Clang 和 LLVM 在默认 Relink、启用 THP 的 Relink 和 libloading（glibc）下的执行耗时和指令 TLB 未命中次数](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/thp-execution.svg)

执行耗时不含加载、大页合并、准备、校验和卸载。指令 TLB 未命中次数覆盖整个进程的用户态执行，包括上述阶段，图中取两次测量的均值。

以上测试于 2026-12-27 使用提交 `34e4028` 完成。测试环境为 Ryzen 9 7945HX、Linux 7.0.11 x86_64、
glibc 2.43 和 Rust 1.96.0。测试固定在 CPU 2 上运行，使用热文件缓存。
采样设置、THP 配置、内存开销与复现步骤见[基准指南](https://github.com/weizhiao/Relink/blob/main/benches/README.md#thp-figure)。

## 快速开始

```toml
[dependencies]
elf_loader = "0.20.0"
```

下面的例子加载动态库、调用函数并释放模块。先按[示例指南](https://github.com/weizhiao/Relink/blob/main/examples/README.md#build-the-example-library)
编译 `libexample.so`，从仓库根目录运行；也可直接执行 `cargo run --example linker_load`。

```rust
use elf_loader::{LinkContext, Linker, input::PathBuf};
use std::ffi::c_int;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut context = LinkContext::for_process();
    let path = PathBuf::from("target/example-library/libexample.so");
    // SAFETY: 示例库按宿主 ABI 编译，并用 -nostdlib 链接，不依赖外部库。
    let lease = unsafe { Linker::new().run().load(&mut context, path)? }.lease;

    // SAFETY: example.c 定义了 int example_add(int, int)。
    unsafe {
        let add = context.module(lease.id())?
            .require::<unsafe extern "C" fn(c_int, c_int) -> c_int>("example_add")?;
        assert_eq!(add(2, 3), 5);
    }
    context.release(lease)?;
    Ok(())
}
```

更多用法：[内存加载](https://github.com/weizhiao/Relink/blob/main/examples/load_from_memory.rs) · [目标文件](https://github.com/weizhiao/Relink/blob/main/examples/load_object.rs) · [宿主库导入](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs)。

## 平台支持

| 指令集 | 动态库 / 可执行文件 | `.o` / `ET_REL` |
| --- | --- | --- |
| `x86_64` | ✅ | ✅ |
| `x86` | ✅ | ✅ |
| `aarch64` | ✅ | ✅ |
| `arm` | ✅ | ✅ |
| `riscv64` | ✅ | ✅ |
| `riscv32` | ✅ | ✅ |
| `loongarch64` | ✅ | ✅ |
| `xtensa` | ✅ | ✅ |
| `amdgpu` | ✅ | — |

`AmdGpuArch` 支持加载和重定位 HSA 代码对象（`.hsaco`，ELF64，`ET_DYN`）。
[ROCr 示例](https://github.com/weizhiao/Relink/tree/main/examples/amdgpu-rocr) 演示如何上传镜像，并在模拟的 `gfx942` 上执行内核。

目标文件支持代码和数据引用，包括跨对象函数调用。目前尚未支持目标文件中的 TLS 重定位。

已在 QEMU 模拟的 ESP32 上验证 Xtensa 原生执行（窗口寄存器 ABI）。裸机应用通过 `TlsResolver` 提供线程存储。[ESP32 示例](examples/xtensa-qemu)

## Feature 开关

默认 `full` 启用 `std`、`object` 和 `lazy-binding`。最小宿主配置：

```toml
elf_loader = { version = "0.20.0", default-features = false, features = ["std"] }
```

<details>
<summary>查看全部 feature</summary>

| Feature | 默认 | 作用 |
| --- | --- | --- |
| `std` | 是 | 启用标准库集成和默认线程存储；在 Linux/Android 上使用原生平台服务，在使用 glibc 或 musl 的 Linux 以及 Android API 30+ 上提供 `host::HostApi::open` |
| `lazy-binding` | 是 | 启用内置的本机 PLT/GOT lazy binder |
| `object` | 是 | 启用可重定位目标文件（`ET_REL`）加载和 `LoaderRun::load_object()` |
| `version` | 否 | 启用带符号版本的查找，例如 `get_version()` |
| `log` | 否 | 启用基于 `log` 的加载与重定位诊断输出 |
| `portable-atomic` | 否 | 为不支持原生指针宽度原子操作的目标提供支持 |
| `use-syscall` | 否 | 使用 Linux syscall 后端；不能与 `std` 同时启用 |
| `full` | 是 | 便捷组合：`lazy-binding`、`object`、`std` |

</details>

TLS 通过 resolver 配置，无需 feature 开关；宿主库需要显式导入，见[示例](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs)。

默认 resolver 的所有注册（包括静态 TLS 和自定义 provider）都要求启用 `std` 的 Linux/Android 线程存储后端；其他平台及 `no_std` 环境需提供自定义 resolver。
线程清理和指针生命周期要求见 [TLS API](https://docs.rs/elf_loader/latest/elf_loader/tls/index.html)。
使用 `use-syscall` 时，需禁用默认 feature，且不能启用 `std`。

## 参与贡献

提交 [Issue](https://github.com/weizhiao/Relink/issues) 反馈问题，或按[贡献指南](https://github.com/weizhiao/Relink/blob/main/CONTRIBUTING_zh.md) 提交改进。

## 许可证

采用 [MIT](https://github.com/weizhiao/Relink/blob/main/LICENSE-MIT) 或 [Apache-2.0](https://github.com/weizhiao/Relink/blob/main/LICENSE-APACHE) 双许可证。

## 贡献者

<a href="https://github.com/weizhiao/Relink/graphs/contributors">
  <img src="https://contributors-img.web.app/image?repo=weizhiao/Relink" alt="Project contributors">
</a>
