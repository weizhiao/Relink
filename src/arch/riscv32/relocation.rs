//! RISC-V 32-bit ELF relocation numbering.

use elf::abi::*;

use crate::Result;
use crate::arch::{riscv, unsupported_abi};
use crate::elf::{Elf32Layout, ElfHeader, ElfMachine, ElfRela, ElfRelocationType};
use crate::lazy::LazyPlacement;
use crate::relocation::RelocationArch;

/// RISC-V 32-bit architecture marker.
#[derive(Debug, Clone, Copy, Default)]
pub struct RiscV32Arch;

impl RelocationArch for RiscV32Arch {
    #[cfg(feature = "object")]
    type ObjectBackend = crate::arch::riscv::RiscVObject;
    #[cfg(not(feature = "object"))]
    type ObjectBackend = ();
    const MACHINE: ElfMachine = ElfMachine::RISCV;
    #[cfg(target_arch = "riscv32")]
    const ELF_FLAGS: u32 = riscv::native_float_abi();
    type Layout = Elf32Layout;
    type Relocation = ElfRela<Self::Layout>;

    const RELATIVE: ElfRelocationType = ElfRelocationType::new(R_RISCV_RELATIVE);
    const SYMBOLIC: ElfRelocationType = ElfRelocationType::new(R_RISCV_32);
    const JUMP_SLOT: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_JUMP_SLOT));
    const IRELATIVE: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_IRELATIVE));
    const COPY: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_COPY));

    const DTPMOD: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_TLS_DTPMOD32));
    const DTPOFF: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_TLS_DTPREL32));
    const TPOFF: Option<ElfRelocationType> = Some(ElfRelocationType::new(R_RISCV_TLS_TPREL32));
    const TLS_DTV_OFFSET: usize = 0x800;
    const LAZY_BINDING: LazyPlacement = LazyPlacement::Slots {
        context: 1,
        resolver: 0,
    };

    // `true` only when this ZST is the host's relocation backend.
    const SUPPORTS_NATIVE_RUNTIME: bool = cfg!(target_arch = "riscv32");

    #[inline]
    fn validate_header(header: &ElfHeader<Self::Layout>) -> Result<()> {
        let flags = header.e_flags();
        if flags & EF_RISCV_RVE != 0 {
            return unsupported_abi(Self::MACHINE, "RVE ABI is not supported");
        }
        if Self::SUPPORTS_NATIVE_RUNTIME {
            riscv::validate_native_float_abi(Self::MACHINE, flags)?;
        }
        Ok(())
    }

    #[inline]
    fn rel_type_to_str(r_type: ElfRelocationType) -> &'static str {
        match r_type.raw() {
            R_RISCV_NONE => "R_RISCV_NONE",
            R_RISCV_32 => "R_RISCV_32",
            R_RISCV_RELATIVE => "R_RISCV_RELATIVE",
            R_RISCV_COPY => "R_RISCV_COPY",
            R_RISCV_JUMP_SLOT => "R_RISCV_JUMP_SLOT",
            R_RISCV_IRELATIVE => "R_RISCV_IRELATIVE",
            _ => "UNKNOWN",
        }
    }
}
