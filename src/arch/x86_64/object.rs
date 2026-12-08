use crate::{
    Result,
    arch::x86_64::X86_64Arch,
    elf::{ElfRelEntry, ElfRelType, ElfRelocationType},
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext},
};
use elf::abi::*;

fn displacement(
    target: VmAddr,
    addend: isize,
    place: VmAddr,
) -> core::result::Result<i32, core::num::TryFromIntError> {
    i32::try_from(target.get() as i128 + addend as i128 - place.get() as i128)
}

impl ObjectBackend<Self> for X86_64Arch {
    const PLT_ENTRY_SIZE: usize = 16;
    fn relocate(
        &mut self,
        helper: &ObjectContext<'_, Self>,
        rel: &ElfRelType<Self>,
        place: VmAddr,
    ) -> Result<()> {
        let addend = rel.read_addend(helper.memory(), place)?;
        let out_of_range = |_| helper.overflow(rel);
        match rel.r_type().raw() {
            R_X86_64_NONE => {}
            R_X86_64_64 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = (sym.get() as u64).wrapping_add_signed(addend as i64);
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_X86_64_32 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value =
                    u32::try_from(sym.get() as i128 + addend as i128).map_err(out_of_range)?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_X86_64_32S => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value =
                    i32::try_from(sym.get() as i128 + addend as i128).map_err(out_of_range)?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_X86_64_PC32 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = displacement(sym, addend, place).map_err(out_of_range)?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_X86_64_PLT32 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = match displacement(sym, addend, place) {
                    Ok(value) => value,
                    Err(_) => {
                        let stub = helper.plt(rel.r_symbol())?;
                        let got = helper.got(rel.r_symbol())?;
                        let offset = displacement(got, -10, stub).map_err(out_of_range)?;
                        let mut bytes = [
                            0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0, 0, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc,
                            0xcc, 0xcc,
                        ];
                        bytes[6..10].copy_from_slice(&offset.to_le_bytes());
                        unsafe { helper.memory().write_bytes(stub, &bytes)? };
                        displacement(stub, addend, place).map_err(out_of_range)?
                    }
                };
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                let addr = helper.got(rel.r_symbol())?;
                let value = displacement(addr, addend, place).map_err(out_of_range)?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            _ => return Err(helper.unsupported(rel)),
        }

        Ok(())
    }

    #[inline]
    fn needs_got(r_type: ElfRelocationType) -> bool {
        matches!(
            r_type.raw(),
            R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_PLT32
        )
    }

    #[inline]
    fn needs_plt(r_type: ElfRelocationType) -> bool {
        r_type.raw() == R_X86_64_PLT32
    }
}
