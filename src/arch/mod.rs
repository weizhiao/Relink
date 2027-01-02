//! Architecture-specific definitions and relocation logic.
//!
//! [`NativeArch`] selects the compilation target. Use [`crate::Loader::with_arch`]
//! to select another architecture for ELF validation and relocation.

use crate::{
    elf::{ElfClass, ElfMachine, ElfTarget},
    relocation::RelocationArch,
};
use elf::abi::{
    EM_386, EM_AARCH64, EM_AMDGPU, EM_ARM, EM_CUDA, EM_LOONGARCH, EM_RISCV, EM_X86_64, EM_XTENSA,
};

#[cold]
fn unsupported_abi(machine: ElfMachine, detail: &'static str) -> crate::Result<()> {
    Err(crate::EhdrError::UnsupportedAbi { machine, detail }.into())
}

/// Runtime tag for a supported target architecture.
///
/// `ArchKind` is used when linker state may contain modules from more than one
/// target architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchKind {
    /// x86-64 (`EM_X86_64`).
    X86_64,
    /// AArch64 (`EM_AARCH64`).
    AArch64,
    /// 64-bit RISC-V (`EM_RISCV` with ELF64 layout).
    RiscV64,
    /// 32-bit RISC-V (`EM_RISCV` with ELF32 layout).
    RiscV32,
    /// LoongArch64 (`EM_LOONGARCH` with ELF64 layout).
    LoongArch64,
    /// 32-bit x86 (`EM_386`).
    X86,
    /// 32-bit ARM (`EM_ARM`).
    Arm,
    /// 32-bit Xtensa (`EM_XTENSA`).
    Xtensa,
    /// 64-bit AMD GPU (`EM_AMDGPU`).
    AmdGpu,
    /// NVIDIA CUDA ELF64 (`EM_CUDA`).
    Cuda,
}

impl ArchKind {
    /// Returns the architecture kind for the current compilation target.
    #[inline]
    pub const fn native() -> Self {
        <NativeArch as RelocationArch>::KIND
    }

    /// Returns the ELF `e_machine` value for this architecture.
    #[inline]
    pub const fn e_machine(self) -> ElfMachine {
        match self {
            Self::X86_64 => ElfMachine::new(EM_X86_64),
            Self::AArch64 => ElfMachine::new(EM_AARCH64),
            Self::RiscV64 | Self::RiscV32 => ElfMachine::new(EM_RISCV),
            Self::LoongArch64 => ElfMachine::new(EM_LOONGARCH),
            Self::X86 => ElfMachine::new(EM_386),
            Self::Arm => ElfMachine::new(EM_ARM),
            Self::Xtensa => ElfMachine::new(EM_XTENSA),
            Self::AmdGpu => ElfMachine::new(EM_AMDGPU),
            Self::Cuda => ElfMachine::new(EM_CUDA),
        }
    }

    /// Resolves an ELF machine/class pair into an architecture kind.
    ///
    /// A few architectures share the same `e_machine` across 32-bit and
    /// 64-bit layouts (notably RISC-V), so callers that are decoding a file
    /// header should prefer [`Self::from_elf_bytes`] over checking
    /// [`Self::e_machine`] alone.
    #[inline]
    pub const fn from_e_machine(machine: ElfMachine, class: ElfClass) -> Option<Self> {
        match (machine.raw(), class) {
            (EM_X86_64, ElfClass::ELF64) => Some(Self::X86_64),
            (EM_AARCH64, ElfClass::ELF64) => Some(Self::AArch64),
            (EM_RISCV, ElfClass::ELF64) => Some(Self::RiscV64),
            (EM_RISCV, ElfClass::ELF32) => Some(Self::RiscV32),
            (EM_LOONGARCH, ElfClass::ELF64) => Some(Self::LoongArch64),
            (EM_386, ElfClass::ELF32) => Some(Self::X86),
            (EM_ARM, ElfClass::ELF32) => Some(Self::Arm),
            (EM_XTENSA, ElfClass::ELF32) => Some(Self::Xtensa),
            (EM_AMDGPU, ElfClass::ELF64) => Some(Self::AmdGpu),
            (EM_CUDA, ElfClass::ELF64) => Some(Self::Cuda),
            _ => None,
        }
    }

    /// Resolves an ELF target description into a supported architecture kind.
    #[inline]
    pub const fn from_elf_target(target: ElfTarget) -> Option<Self> {
        Self::from_e_machine(target.machine(), target.class())
    }

    /// Detects the architecture kind from raw ELF header bytes.
    ///
    /// Requires at least 20 bytes, covering `e_ident`, `e_type`, and
    /// `e_machine`.
    pub fn from_elf_bytes(bytes: &[u8]) -> crate::Result<Option<Self>> {
        Ok(Self::from_elf_target(ElfTarget::from_bytes(bytes)?))
    }
}

impl core::fmt::Display for ArchKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::X86_64 => f.write_str("x86_64"),
            Self::AArch64 => f.write_str("aarch64"),
            Self::RiscV64 => f.write_str("riscv64"),
            Self::RiscV32 => f.write_str("riscv32"),
            Self::LoongArch64 => f.write_str("loongarch64"),
            Self::X86 => f.write_str("x86"),
            Self::Arm => f.write_str("arm"),
            Self::Xtensa => f.write_str("xtensa"),
            Self::AmdGpu => f.write_str("amdgpu"),
            Self::Cuda => f.write_str("cuda"),
        }
    }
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
    }
}
