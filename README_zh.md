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
  <strong>高性能 · 跨架构 · 支持 no_std</strong>
</p>

Relink 是用 Rust 编写的 ELF 加载器与运行时链接器，适用于插件、JIT 和自定义运行时。
你可以指定每个镜像的映射地址，选择由哪些模块提供符号。

[快速开始](#快速开始) · [基准测试](#基准测试) · [平台支持](#平台支持) · [运行示例](https://github.com/weizhiao/Relink/blob/main/examples/README.md) · [API 文档](https://docs.rs/elf_loader)

## 核心能力

- **从文件或内存加载**共享库、可执行文件和可重定位目标文件（`.o` / `.ko`）。
- **自定义链接策略**，控制依赖搜索路径和符号作用域，支持懒绑定、TLS 和符号版本。
- **跨架构加载**，可在主机缓冲区中按目标设备的地址完成重定位。
- **适配裸机和内核**，可在 `no_std` 环境中接入自己的内存映射后端，通过观察器干预加载和重定位。
- **在 Linux 上启用透明大页**，减少指令 TLB 未命中。参见[基准测试](#基准测试)。

## 快速开始

在装有 Rust 和本机 C 编译器（`cc`）的 Linux 上，切换到 [Relink 仓库](https://github.com/weizhiao/Relink) 的 `main` 分支，在仓库根目录运行下面的命令。

```sh
sh examples/run.sh
```

脚本会编译 `libexample.so` 并运行 [`linker_load`](https://github.com/weizhiao/Relink/blob/main/examples/linker_load.rs)。输出应包含 `example_add(2, 3) = 5`。

在自己的项目中，将以下依赖加入 `Cargo.toml`。

```toml
[dependencies]
elf_loader = "0.20.0"
```

下面的代码加载刚才生成的动态库，调用导出函数后释放模块租约。
使用自己的库时，请调整路径和函数签名，确保库及其依赖都可信且与宿主 ABI 兼容。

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

[从内存加载](https://github.com/weizhiao/Relink/blob/main/examples/load_from_memory.rs) · [链接目标文件](https://github.com/weizhiao/Relink/blob/main/examples/load_object.rs) · [导入宿主符号](https://github.com/weizhiao/Relink/blob/main/examples/host_import.rs)

## 基准测试

在 Linux x86_64 上使用热文件缓存加载 10 个系统库时，Relink 比 `libloading` 0.9.1（glibc）节省 **6.1%–41.1%** 的加载时间。下表对各库的加速比取等权几何平均。

| 操作 | 几何平均加速比 | 耗时降幅 |
| --- | ---: | ---: |
| 加载 | **1.25×** | 20.0% |
| 卸载 | 1.01× | 0.9% |
| 符号命中 | **3.21×** | 68.8% |
| 符号未命中 | **19.33×** | 94.8% |

加载和卸载计时不含上下文创建、销毁和宿主模块导入。查找符号时，Relink 只搜索根库的导出符号，`dlsym` 还可能搜索依赖库。未命中耗时包含各自的错误处理成本。

<details>
<summary>各库加载、卸载与符号查找耗时及测试环境</summary>

以上测试于 2026-12-27 使用提交 `34e4028` 完成。测试环境为 Ryzen 9 7945HX、Linux 7.0.11 x86_64、
glibc 2.43 和 Rust 1.96.0。测试固定在 CPU 2 上运行，使用热文件缓存。

图中展示各库的平均耗时和 95% 置信区间，耗时越短越好。

**加载与卸载 · µs**

![Relink 与 libloading 的加载和卸载耗时对比](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/load-teardown.svg)

**符号查找 · ns**

![Relink 与 libloading 的符号命中和未命中耗时对比](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/symbol-lookup.svg)

运行 `taskset -c 2 bash ci/bench.sh` 即可复现。依赖与测量口径见[基准指南](https://github.com/weizhiao/Relink/blob/main/benches/README.md)。

</details>

<details>
<summary>透明大页对 Clang 和 LLVM 执行耗时的影响</summary>

与 `libloading`（glibc）相比，Relink 启用 `ThpPolicy::Collapse` 后，
Clang 的平均执行耗时从 480.2 ms 降至 456.4 ms，**缩短 4.96%**。
LLVM 的平均执行耗时从 801.6 ms 降至 791.8 ms，**缩短 1.22%**。
两项负载的指令 TLB 未命中次数分别减少 **99.97%** 和 **99.96%**。

![Clang 和 LLVM 在默认 Relink、启用 THP 的 Relink 和 libloading（glibc）下的执行耗时和指令 TLB 未命中次数](https://raw.githubusercontent.com/weizhiao/Relink/main/benches/figures/thp-execution.svg)

执行耗时不含加载、大页合并、准备、校验和卸载。指令 TLB 未命中次数覆盖整个进程的用户态执行，包括上述阶段，图中取两次测量的均值。

采样设置、THP 配置、内存开销与复现步骤见[基准指南](https://github.com/weizhiao/Relink/blob/main/benches/README.md#thp-figure)。

</details>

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
| `amdgpu`（`main`） | ✅ | — |
| `cuda`（`main`） | ✅ | — |

**仅限 `main` 分支**。已发布的 `0.20.0` 尚不包含 GPU 支持、`mapping_layout()` 和下述自定义架构接口。

在自己的 crate 中实现 [`RelocationArch`](https://github.com/weizhiao/Relink/blob/main/src/relocation/traits.rs)，
即可通过 `Loader::with_arch` 或 `Linker::with_arch` 选择自定义架构。宿主机没有内置后端时，需显式选择目标并用 `Domain::new` 创建执行环境。

`AmdGpuArch` 支持加载和重定位 HSA 代码对象（`.hsaco`，ELF64，`ET_DYN`）。
[ROCr 示例](https://github.com/weizhiao/Relink/tree/main/examples/amdgpu-rocr) 演示如何上传镜像，并在模拟的 `gfx942` 上执行内核。

在 64 位小端主机上，可用 `arch::cuda::Cubin` 加载已链接的 NVIDIA CUBIN（ELF64，`ET_EXEC`）。
若设备对节的对齐要求高于 ELF 声明的值，可用 `parse_with_alignment()` 逐节指定最小对齐值。
运行时按 `mapping_layout()` 分配显存，再调用 `relocate()`，在主机缓冲区中按显存地址完成重定位。
整个模块只需上传一次，多个内核可共享全局数据。PTX 编译、fatbinary 选择和内核启动由运行时负责。

目标文件支持代码和数据引用，包括跨对象函数调用。目前尚未支持目标文件中的 TLS 重定位。

已在 QEMU 模拟的 ESP32 上验证 Xtensa 原生执行（窗口寄存器 ABI）。裸机应用通过 `TlsResolver` 提供线程存储。[ESP32 示例](https://github.com/weizhiao/Relink/tree/main/examples/xtensa-qemu)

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
