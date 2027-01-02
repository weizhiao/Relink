//! # Relink
//!
//! Relink is a `no_std`-friendly ELF loader and runtime linker for Rust.
//! It maps ELF images from files or memory, performs relocations at runtime, and exposes
//! typed symbol lookups with Rust lifetimes.
//!
//! Only load trusted images and dependencies that match the target ABI.
//! Relocation may run IFUNC and IRELATIVE resolvers before constructors.
//! Unloading may run finalizers.
//!
//! ## Start with [`Loader`]
//!
//! [`Loader::run`] binds a [`Domain`] to a loading operation. Choose how to map the input.
//!
//! - [`load`](loader::LoaderRun::load) detects the image type.
//! - [`load_dynamic`](loader::LoaderRun::load_dynamic) requires a `PT_DYNAMIC` segment.
//! - [`scan`](loader::LoaderRun::scan) reads metadata before
//!   [`load_scanned`](loader::LoaderRun::load_scanned) maps the image.
//! - `load_object` maps an `ET_REL` object with the `object` feature.
//!
//! Inputs include file paths, raw bytes, [`input::ElfFile`] and [`input::ElfBinary`].
//!
//! ## Resolving imports with host symbols
//!
//! Use [`RelocatorRun::with_modules`](relocation::RelocatorRun::with_modules) to supply
//! the plugin's imports. This plugin calls `host_double` from its `run` function.
//!
//! ```rust,no_run
//! use elf_loader::{
//!     Loader, Relocator, Result,
//!     AddressSpaceId, Domain,
//!     image::{SyntheticSymbol, SyntheticModule},
//! };
//!
//! extern "C" fn host_double(value: i32) -> i32 {
//!     value * 2
//! }
//!
//! fn main() -> Result<()> {
//!     let domain = Domain::native(AddressSpaceId::PROCESS);
//!     let host = SyntheticModule::new(
//!         &domain,
//!         "__host",
//!         [SyntheticSymbol::function(c"host_double", host_double as *const ())],
//!     );
//!
//!     let raw = Loader::new().run(domain).load_dynamic("path/to/host_plugin.so")?;
//!     let relocator = Relocator::new();
//!     let relocation = relocator.run(raw).with_modules([host])?;
//!     // SAFETY: The trusted plugin imports `host_double` with the C ABI above.
//!     let lib = unsafe { relocation.relocate()? };
//!
//!     // SAFETY: The plugin exports `int32_t run(int32_t)` with the C ABI.
//!     let value = unsafe {
//!         let run = lib.require::<unsafe extern "C" fn(i32) -> i32>("run")?;
//!         run(21)
//!     };
//!     assert_eq!(value, 42);
//!     Ok(())
//! }
//! ```
//!
//! ## Loading dependencies with [`Linker`]
//!
//! [`LinkerRun::load`](linker::LinkerRun::load) loads `DT_NEEDED` dependencies into
//! a [`LinkContext`]. The default [`linker::SearchPathResolver`] opens explicit paths.
//! Configure search paths for bare names or implement [`linker::KeyResolver`] for
//! in-memory images and other sources.
//!
//! ```rust,no_run
//! use elf_loader::{
//!     LinkContext, Linker, Result,
//!     input::PathBuf,
//!     linker::SearchPathResolver,
//! };
//!
//! fn main() -> Result<()> {
//!     let root = PathBuf::from("path/to/plugin.so");
//!     let mut context = LinkContext::for_process();
//!     let mut resolver = SearchPathResolver::new();
//!     resolver.push_rpath();
//!     resolver.push_runpath();
//!
//!     let linker = Linker::new().with_resolver(resolver);
//!     // SAFETY: The plugin and its RPATH/RUNPATH dependencies are trusted native builds.
//!     let lease = unsafe { linker.run().load(&mut context, root)? }.lease;
//!
//!     let module = context.module(lease.id())?;
//!     // SAFETY: The plugin exports `int32_t run(int32_t)`. The lease covers the call.
//!     unsafe {
//!         let run = module.require::<unsafe extern "C" fn(i32) -> i32>("run")?;
//!         run(21);
//!     }
//!     context.release(lease)?;
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Observer hooks
//!
//! Attach observers to a single run to inspect or override events without
//! changing the reusable [`Loader`] or [`Linker`].
//!
//! ```rust,no_run
//! use elf_loader::{
//!     Loader, Result,
//!     arch::NativeArch,
//!     observer::{BeforeLoadEvent, LoadObserver},
//!     relocation::RelocationArch,
//!     AddressSpaceId, Domain,
//! };
//!
//! struct TraceLoads;
//!
//! impl LoadObserver for TraceLoads {
//!     fn on_before_load(
//!         &mut self,
//!         event: BeforeLoadEvent<'_, (), <NativeArch as RelocationArch>::Layout>,
//!     ) -> Result<()> {
//!         let _path = event.path();
//!         let _is_dynamic = event.is_dynamic();
//!         Ok(())
//!     }
//! }
//!
//! fn main() -> Result<()> {
//!     let _raw = Loader::new()
//!         .run(Domain::native(AddressSpaceId::PROCESS))
//!         .with_observer(TraceLoads)
//!         .load_dynamic("path/to/lib.so")?;
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Feature flags
//!
//! The default `full` feature enables `std`, `object`, and `lazy-binding`.
//! Disable default features for `no_std` builds. `use-syscall` and `std` are
//! mutually exclusive.
//!
//! TLS relocation support is always available. Domains start with TLS disabled.
//! Enable it with [`Domain::with_tls`].
//!
//! - `lazy-binding` provides `NativeLazyBinder`. Binding stays eager until you
//!   configure a binder with [`Relocator::with_lazy_binder`]. Custom [`lazy::LazyBinder`]
//!   implementations work without this feature. See [`relocation::BindingMode`]
//!   for the effect of lazy binding on GNU RELRO.
//! - `object` enables `loader::LoaderRun::load_object` and `ET_REL` loading.
//! - `version` enables versioned symbol lookups with `get_version`.
//! - `std` enables standard-library integration and host imports on Linux with
//!   glibc or dynamically linked musl, and on Android API 30 or later.
//! - `log` enables diagnostics, `portable-atomic` supplies atomic operations,
//!   and `use-syscall` selects direct Linux system calls.
//!
//! ## Platforms and examples
//!
//! - The [`examples`](https://github.com/weizhiao/Relink/tree/main/examples) directory
//!   covers loading from memory, `linker::LinkerRun::load`, observer hooks,
//!   and object loading.
//! - The crate currently targets `x86_64`, `x86`, `aarch64`, `arm`, `riscv64`, `riscv32`,
//!   `loongarch64`, and little-endian `xtensa`.
//! - Little-endian Xtensa ELF32 shared libraries support TLS relocations and lazy PLT
//!   binding. Native ABI support is tested on the ESP32 windowed ABI in QEMU.
//! - The CPU targets above support relocatable objects with the `object` feature.
//! - [`arch::amdgpu::AmdGpuArch`] loads linked AMD HSA code objects.
//! - [`arch::cuda::Cubin`] loads linked NVIDIA CUBINs.
//!
//! For both GPU targets, the caller manages device memory and kernel dispatch.
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]
#![warn(
    missing_docs,
    unreachable_pub,
    clippy::unnecessary_wraps,
    clippy::unnecessary_lazy_evaluations,
    clippy::collapsible_if,
    clippy::cast_lossless,
    clippy::explicit_iter_loop,
    clippy::manual_assert,
    clippy::needless_question_mark,
    clippy::needless_return,
    clippy::needless_update,
    clippy::redundant_clone,
    clippy::redundant_else,
    clippy::redundant_static_lifetimes
)]
#![allow(
    clippy::len_without_is_empty,
    clippy::unnecessary_cast,
    clippy::uninit_vec
)]
extern crate alloc;

#[cfg(all(feature = "use-syscall", feature = "std"))]
compile_error!(
    "use-syscall cannot be combined with std; disable default features for a syscall build"
);

/// Compile-time check for supported architectures
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "riscv32",
    target_arch = "loongarch64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "xtensa",
)))]
compile_error!(
    "Unsupported target architecture. Supported architectures: x86_64, aarch64, riscv64, riscv32, loongarch64, x86, arm, xtensa"
);

mod aligned_bytes;
pub mod arch;
pub mod elf;
mod entity;
pub mod error;
mod hint;
#[cfg(relink_host)]
pub mod host;
pub mod image;
pub mod input;
pub mod lazy;
pub mod linker;
pub mod loader;
mod logging;
pub mod memory;
#[cfg(feature = "object")]
pub mod object;
pub mod observer;
pub mod os;
pub mod relocation;
pub mod runtime;
mod segment;
mod sync;
pub mod tls;

pub(crate) use aligned_bytes::{AlignedBytes, try_cast_bytes};
pub(crate) use error::*;

pub use aligned_bytes::ByteRepr;
pub use error::Error;
pub use linker::{LinkContext, Linker};
pub use loader::Loader;
pub use relocation::Relocator;
pub use runtime::{AddressSpaceId, Domain};

/// Result returned by loader and linker operations.
pub type Result<T> = core::result::Result<T, Error>;
