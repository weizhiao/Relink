//! Xtensa ELF relocation numbering.

use elf::abi::EM_XTENSA;

use crate::{
    LazyBindingError, RelocationError, Result,
    arch::ArchKind,
    elf::{Elf32Layout, ElfMachine, ElfRela, ElfRelocationType},
    lazy::LazyPlacement,
    memory::{ImageMemory, ImageMemoryExt, RegionAccess},
    observer::{HandleResult, RelocationEvent},
    relocation::RelocationArch,
    tls::TlsResolver,
};

const R_XTENSA_NONE: u32 = 0;
pub(super) const R_XTENSA_32: u32 = 1;
const R_XTENSA_RTLD: u32 = 2;
const R_XTENSA_GLOB_DAT: u32 = 3;
const R_XTENSA_JMP_SLOT: u32 = 4;
const R_XTENSA_RELATIVE: u32 = 5;
pub(super) const R_XTENSA_PLT: u32 = 6;
const R_XTENSA_TLSDESC_FN: u32 = 50;
const R_XTENSA_TLSDESC_ARG: u32 = 51;
const R_XTENSA_TLS_DTPOFF: u32 = 52;
const R_XTENSA_TLS_TPOFF: u32 = 53;
const R_XTENSA_TLS_FUNC: u32 = 54;
const R_XTENSA_TLS_ARG: u32 = 55;
const R_XTENSA_TLS_CALL: u32 = 56;

/// Xtensa 32-bit architecture marker.
///
/// Supports little-endian ELF32 shared libraries, including split TLS descriptors.
/// Native execution is tested on the ESP32 windowed ABI.
#[derive(Debug, Clone, Copy, Default)]
pub struct XtensaArch;

impl RelocationArch for XtensaArch {
    #[cfg(feature = "object")]
    type ObjectBackend = Self;
    const KIND: ArchKind = ArchKind::Xtensa;
    const MACHINE: ElfMachine = ElfMachine::new(EM_XTENSA);
    type Layout = Elf32Layout;
    type Relocation = ElfRela<Self::Layout>;

    const NONE: ElfRelocationType = ElfRelocationType::new(R_XTENSA_NONE);
    const RELATIVE: ElfRelocationType = ElfRelocationType::new(R_XTENSA_RELATIVE);
    const GOT: ElfRelocationType = ElfRelocationType::new(R_XTENSA_GLOB_DAT);
    const SYMBOLIC: ElfRelocationType = ElfRelocationType::new(R_XTENSA_32);
    const JUMP_SLOT: ElfRelocationType = ElfRelocationType::new(R_XTENSA_JMP_SLOT);
    const IRELATIVE: Option<ElfRelocationType> = None;
    const COPY: Option<ElfRelocationType> = None;

    const DTPMOD: Option<ElfRelocationType> = None;
    const DTPOFF: ElfRelocationType = ElfRelocationType::new(R_XTENSA_TLS_DTPOFF);
    const TPOFF: ElfRelocationType = ElfRelocationType::new(R_XTENSA_TLS_TPOFF);
    const SUPPORTS_NATIVE_RUNTIME: bool = cfg!(target_arch = "xtensa");
    const LAZY_BINDING: LazyPlacement = LazyPlacement::Custom;

    fn is_tlsdesc(r_type: ElfRelocationType) -> bool {
        matches!(r_type.raw(), R_XTENSA_TLSDESC_FN | R_XTENSA_TLSDESC_ARG)
    }

    #[inline]
    fn apply_relative<Memory>(rel: &Self::Relocation, memory: &Memory) -> Result<()>
    where
        Memory: ImageMemory,
    {
        let base = memory.base();
        let place = base + rel.r_offset();
        unsafe {
            memory.update_value::<u32>(place, |addend| addend.wrapping_add(base.get() as u32))
        }
    }

    #[inline]
    fn relocate_custom<D, R, Tls>(
        event: &mut RelocationEvent<'_, D, Self, R, Tls>,
    ) -> Result<HandleResult>
    where
        D: Send + Sync + 'static,
        R: RegionAccess,
        Tls: TlsResolver<Self>,
    {
        let rel = event.rel();
        let value = match (rel.r_type().raw(), event.tls_descriptor) {
            (R_XTENSA_TLSDESC_FN, Some(desc)) => desc.resolver().get(),
            (R_XTENSA_TLSDESC_ARG, Some(desc)) => desc.arg(),
            (R_XTENSA_RTLD, _) => {
                // Eager relocation replaces the jump slots directly.
                let value = match rel.r_addend() {
                    1 => event.lazy().map(|lazy| lazy.resolver()),
                    2 => event.lazy().map(|lazy| lazy.context()),
                    _ => {
                        return Err(
                            RelocationError::LazyBinding(LazyBindingError::Unsupported).into()
                        );
                    }
                };
                let Some(value) = value else {
                    return Ok(HandleResult::Handled);
                };
                value.get()
            }
            _ => return Ok(HandleResult::Unhandled),
        };
        unsafe { event.memory().write_value(event.place(), value as u32)? };
        Ok(HandleResult::Handled)
    }

    #[inline]
    fn rel_type_to_str(r_type: ElfRelocationType) -> &'static str {
        match r_type.raw() {
            R_XTENSA_NONE => "R_XTENSA_NONE",
            R_XTENSA_32 => "R_XTENSA_32",
            R_XTENSA_RTLD => "R_XTENSA_RTLD",
            R_XTENSA_GLOB_DAT => "R_XTENSA_GLOB_DAT",
            R_XTENSA_JMP_SLOT => "R_XTENSA_JMP_SLOT",
            R_XTENSA_RELATIVE => "R_XTENSA_RELATIVE",
            R_XTENSA_PLT => "R_XTENSA_PLT",
            R_XTENSA_TLSDESC_FN => "R_XTENSA_TLSDESC_FN",
            R_XTENSA_TLSDESC_ARG => "R_XTENSA_TLSDESC_ARG",
            R_XTENSA_TLS_DTPOFF => "R_XTENSA_TLS_DTPOFF",
            R_XTENSA_TLS_TPOFF => "R_XTENSA_TLS_TPOFF",
            R_XTENSA_TLS_FUNC => "R_XTENSA_TLS_FUNC",
            R_XTENSA_TLS_ARG => "R_XTENSA_TLS_ARG",
            R_XTENSA_TLS_CALL => "R_XTENSA_TLS_CALL",
            _ => "UNKNOWN",
        }
    }
}
