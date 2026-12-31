//! Cross-load AMD HSA code objects with [`crate::Loader::with_arch`].
//!
//! [`AmdGpuArch`] accepts linked ELF64 `.hsaco` images (HSA V3 or later).
//! Use a 64-bit little-endian host. [`crate::os::FixedMmap::new`] lets you
//! relocate a host copy for the device address. Resolve the descriptor export
//! (`<kernel>.kd`) with [`crate::image::Module::resolve_symbol`]. The caller
//! selects a compatible GPU, uploads the image and dispatches the kernel.
//! See the [ROCr example](https://github.com/weizhiao/Relink/tree/main/examples/amdgpu-rocr).

use crate::{
    Result,
    arch::{ArchKind, unsupported_abi},
    elf::{Elf64Layout, ElfFileType, ElfHeader, ElfRela, ElfRelocationType},
    relocation::RelocationArch,
};

const ELFOSABI_AMDGPU_HSA: u8 = 64;
const ELFABIVERSION_AMDGPU_HSA_V3: u8 = 1;
const R_AMDGPU_ABS64: u32 = 3;
const R_AMDGPU_RELATIVE64: u32 = 13;

/// AMDGPU ELF64 dynamic relocations (`ABS64` and `RELATIVE64`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AmdGpuArch;

impl RelocationArch for AmdGpuArch {
    #[cfg(feature = "object")]
    type ObjectBackend = ();
    const KIND: ArchKind = ArchKind::AmdGpu;
    type Layout = Elf64Layout;
    type Relocation = ElfRela<Self::Layout>;

    const RELATIVE: ElfRelocationType = ElfRelocationType::new(R_AMDGPU_RELATIVE64);
    const SYMBOLIC: ElfRelocationType = ElfRelocationType::new(R_AMDGPU_ABS64);

    fn validate_header(header: &ElfHeader<Self::Layout>) -> Result<()> {
        header.check_file_type(&[ElfFileType::DYN])?;
        if header.os_abi() != ELFOSABI_AMDGPU_HSA
            || header.abi_version() < ELFABIVERSION_AMDGPU_HSA_V3
        {
            return unsupported_abi(Self::MACHINE, "expected AMDGPU HSA code object v3 or later");
        }
        Ok(())
    }

    fn rel_type_to_str(r_type: ElfRelocationType) -> &'static str {
        match r_type.raw() {
            0 => "R_AMDGPU_NONE",
            R_AMDGPU_ABS64 => "R_AMDGPU_ABS64",
            R_AMDGPU_RELATIVE64 => "R_AMDGPU_RELATIVE64",
            _ => "UNKNOWN",
        }
    }
}
