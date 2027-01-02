//! Architecture-specific definitions and relocation logic.
//!
//! Use [`crate::elf::ElfTarget`] to identify a file's target and
//! [`crate::Loader::with_arch`] to select a built-in or custom backend.
//! Hosts without a native backend require an explicit target.

use crate::elf::ElfMachine;

#[cold]
fn unsupported_abi(machine: ElfMachine, detail: &'static str) -> crate::Result<()> {
    Err(crate::EhdrError::UnsupportedAbi { machine, detail }.into())
}

/// Words written by one TLS descriptor relocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsDescRelocation {
    /// Write the resolver and argument as two consecutive target words.
    Pair,
    /// Write only the resolver address of a split descriptor.
    Resolver,
    /// Write only the argument of a split descriptor.
    Argument,
}

/// Native entry points for the target's TLSDESC calling convention.
///
/// The default [`crate::tls::TlsResolver::bind_tlsdesc`] writes these addresses
/// into descriptors. Each entry must remain executable while in use.
#[derive(Clone, Copy, Debug)]
pub struct TlsDescResolvers {
    /// Accepts a thread-pointer-relative offset. If absent, defined symbols
    /// always use the dynamic entry.
    pub static_resolver: Option<*const ()>,
    /// Accepts a pointer to a C-layout pair containing the `__tls_get_addr`
    /// address (`usize`) followed by a [`crate::tls::TlsIndex`].
    pub dynamic_resolver: *const (),
    /// Accepts the relocation addend for an undefined weak symbol.
    pub undefweak_resolver: *const (),
}

pub mod aarch64;
pub mod amdgpu;
pub mod arm;
pub mod cuda;
pub mod loongarch64;
pub(crate) mod riscv;
pub mod riscv32;
pub mod riscv64;
pub mod x86;
pub mod x86_64;
pub mod xtensa;

cfg_if::cfg_if! {
    if #[cfg(target_arch = "x86_64")]{
        pub use x86_64::*;
        pub use x86_64::X86_64Arch as NativeArch;
    }else if #[cfg(target_arch = "riscv64")]{
        pub use riscv64::*;
        pub use riscv64::RiscV64Arch as NativeArch;
    }else if #[cfg(target_arch = "riscv32")]{
        pub use riscv32::*;
        pub use riscv32::RiscV32Arch as NativeArch;
    }else if #[cfg(target_arch="aarch64")]{
        pub use aarch64::*;
        pub use aarch64::AArch64Arch as NativeArch;
    }else if #[cfg(target_arch="loongarch64")]{
        pub use loongarch64::*;
        pub use loongarch64::LoongArch64Arch as NativeArch;
    }else if #[cfg(target_arch = "x86")]{
        pub use x86::*;
        pub use x86::X86Arch as NativeArch;
    }else if #[cfg(target_arch = "arm")]{
        pub use arm::*;
        pub use arm::ArmArch as NativeArch;
    }else if #[cfg(target_arch = "xtensa")]{
        pub use xtensa::*;
        pub use xtensa::XtensaArch as NativeArch;
    } else {
        /// Placeholder on hosts without a native backend. Select a target with
        /// [`crate::Loader::with_arch`] or [`crate::Linker::with_arch`].
        #[derive(Debug, Clone, Copy)]
        pub enum NativeArch {}

        impl crate::relocation::RelocationArch for NativeArch {
            type Layout = crate::elf::NativeElfLayout;
            type Relocation = crate::elf::ElfRela<Self::Layout>;
            type ObjectBackend = ();
            const MACHINE: ElfMachine = ElfMachine::NONE;
            const RELATIVE: crate::elf::ElfRelocationType = Self::NONE;
            const SYMBOLIC: crate::elf::ElfRelocationType = Self::NONE;

            fn validate_header(_: &crate::elf::ElfHeader<Self::Layout>) -> crate::Result<()> {
                unsupported_abi(Self::MACHINE, "select an explicit target using Loader::with_arch()")
            }
        }
    }
}
