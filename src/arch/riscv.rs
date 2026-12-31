use crate::{Result, elf::ElfMachine};
use elf::abi::*;

#[inline]
pub(crate) fn validate_native_float_abi(machine: ElfMachine, flags: u32) -> Result<()> {
    if flags & EF_RISCV_FLOAT_ABI_MASK != native_float_abi() {
        return super::unsupported_abi(machine, "floating-point ABI does not match native target");
    }
    Ok(())
}

#[inline]
pub(super) const fn native_float_abi() -> u32 {
    if cfg!(riscv_float_abi = "q") {
        EF_RISCV_FLOAT_ABI_QUAD
    } else if cfg!(riscv_float_abi = "d") {
        EF_RISCV_FLOAT_ABI_DOUBLE
    } else if cfg!(riscv_float_abi = "f") {
        EF_RISCV_FLOAT_ABI_SINGLE
    } else {
        // build.rs requires an explicit ABI for native RISC-V targets.
        // On other architectures this native-only validation is not called.
        EF_RISCV_FLOAT_ABI_SOFT
    }
}

#[cfg(feature = "object")]
mod object;
#[cfg(feature = "object")]
pub use object::RiscVObject;
