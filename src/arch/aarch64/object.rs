use super::AArch64Arch;
use crate::{
    Result,
    elf::{ElfRelType, ElfRelocationType},
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext, SlotKind},
};
use elf::abi::*;

impl ObjectBackend<Self> for AArch64Arch {
    // ldr x16, .+8; br x16; .quad target
    const PLT_ENTRY_SIZE: usize = 16;
    fn required_slots(kind: ElfRelocationType) -> SlotKind {
        match kind.raw() {
            R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC => SlotKind::Got,
            R_AARCH64_CALL26 | R_AARCH64_JUMP26 => SlotKind::Plt,
            _ => SlotKind::None,
        }
    }
    unsafe fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, Self>,
        rel: &ElfRelType<Self>,
        place: VmAddr,
    ) -> Result<()> {
        let kind = rel.r_type().raw();
        let sym = if Self::required_slots(rel.r_type()) == SlotKind::Got {
            ctx.got(rel.r_symbol())?
        } else {
            ctx.symbol_addr(rel.r_symbol())
        };
        let target = sym.wrapping_add_signed(rel.r_addend()).get() as u64;
        let delta = i128::from(target) - place.get() as i128;
        let memory = ctx.memory();
        let checked = |value: i128, bits: u32| {
            let bound = 1i128 << (bits - 1);
            if (-bound..bound).contains(&value) {
                Ok(value as u32)
            } else {
                Err(ctx.overflow(rel))
            }
        };
        let (mask, bits) = match kind {
            0 => return Ok(()),
            R_AARCH64_ABS64 => return unsafe { memory.write_value(place, target) },
            R_AARCH64_ABS32 => {
                return unsafe {
                    memory.write_value(place, u32::try_from(target).map_err(|_| ctx.overflow(rel))?)
                };
            }
            R_AARCH64_PREL64 => return unsafe { memory.write_value(place, delta as u64) },
            R_AARCH64_PREL32 => return unsafe { memory.write_value(place, checked(delta, 32)?) },
            R_AARCH64_CALL26 | R_AARCH64_JUMP26 => {
                if delta & 3 != 0 {
                    return Err(ctx.overflow(rel));
                }
                let off = if let Ok(v) = checked(delta >> 2, 26) {
                    v
                } else {
                    // The literal carries S+A; the branch itself targets the veneer.
                    let stub = ctx.plt(rel.r_symbol())?;
                    if rel.r_addend() != 0 {
                        return Err(ctx.overflow(rel));
                    }
                    unsafe {
                        memory.write_value(stub, [0x58000050u32, 0xd61f0200])?;
                        memory.write_value(stub.wrapping_add_signed(8), target)?;
                    }
                    checked((stub.get() as i128 - place.get() as i128) >> 2, 26)?
                };
                (0x03ff_ffff, off)
            }
            R_AARCH64_ADR_PREL_LO21
            | R_AARCH64_ADR_PREL_PG_HI21
            | R_AARCH64_ADR_PREL_PG_HI21_NC
            | R_AARCH64_ADR_GOT_PAGE => {
                let imm = if kind == R_AARCH64_ADR_PREL_LO21 {
                    delta
                } else {
                    i128::from(target >> 12) - (place.get() >> 12) as i128
                };
                let imm = if kind == R_AARCH64_ADR_PREL_PG_HI21_NC {
                    imm as u32
                } else {
                    checked(imm, 21)?
                };
                (0x60ff_ffe0, ((imm & 3) << 29) | ((imm >> 2) << 5))
            }
            R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LD64_GOT_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC => {
                let scale = match kind {
                    R_AARCH64_LDST16_ABS_LO12_NC => 1,
                    R_AARCH64_LDST32_ABS_LO12_NC => 2,
                    R_AARCH64_LDST64_ABS_LO12_NC | R_AARCH64_LD64_GOT_LO12_NC => 3,
                    R_AARCH64_LDST128_ABS_LO12_NC => 4,
                    _ => 0,
                };
                if target & ((1 << scale) - 1) != 0 {
                    return Err(ctx.overflow(rel));
                }
                (0x003f_fc00, (((target as u32) & 0xfff) >> scale) << 10)
            }
            R_AARCH64_LD_PREL_LO19 | R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14 => {
                if delta & 3 != 0 {
                    return Err(ctx.overflow(rel));
                }
                let width = if kind == R_AARCH64_TSTBR14 { 14 } else { 19 };
                (((1 << width) - 1) << 5, checked(delta >> 2, width)? << 5)
            }
            _ => return Err(ctx.unsupported(rel)),
        };
        unsafe { memory.update_value::<u32>(place, |v| (v & !mask) | (bits & mask)) }
    }
}
