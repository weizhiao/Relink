use super::LoongArch64Arch;
use crate::{
    Result,
    elf::{ElfRelType, ElfRelocationType},
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext, SlotKind},
};

const R_LARCH_32: u32 = 1;
const R_LARCH_64: u32 = 2;
const R_LARCH_ADD32: u32 = 50;
const R_LARCH_SUB32: u32 = 55;
const R_LARCH_ADD6: u32 = 105;
const R_LARCH_SUB6: u32 = 106;
const R_LARCH_B16: u32 = 64;
const R_LARCH_B21: u32 = 65;
const R_LARCH_B26: u32 = 66;
const R_LARCH_ABS_HI20: u32 = 67;
const R_LARCH_ABS_LO12: u32 = 68;
const R_LARCH_ABS64_LO20: u32 = 69;
const R_LARCH_ABS64_HI12: u32 = 70;
const R_LARCH_PCALA_HI20: u32 = 71;
const R_LARCH_PCALA_LO12: u32 = 72;
const R_LARCH_GOT_PC_HI20: u32 = 75;
const R_LARCH_GOT_PC_LO12: u32 = 76;
const R_LARCH_32_PCREL: u32 = 99;
const R_LARCH_RELAX: u32 = 100;
const R_LARCH_64_PCREL: u32 = 109;
const R_LARCH_CALL36: u32 = 110;

impl ObjectBackend<Self> for LoongArch64Arch {
    fn required_slots(kind: ElfRelocationType) -> SlotKind {
        match kind.raw() {
            R_LARCH_GOT_PC_HI20 | R_LARCH_GOT_PC_LO12 => SlotKind::Got,
            _ => SlotKind::None,
        }
    }
    unsafe fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, Self>,
        rel: &ElfRelType<Self>,
        place: VmAddr,
    ) -> Result<()> {
        let k = rel.r_type().raw();
        let sym = if Self::required_slots(rel.r_type()) == SlotKind::Got {
            ctx.got(rel.r_symbol())?
        } else {
            ctx.symbol_addr(rel.r_symbol())
        };
        let target = sym.wrapping_add_signed(rel.r_addend()).get() as u64;
        let delta = i128::from(target) - place.get() as i128;
        let m = ctx.memory();
        let (mask, bits) = match k {
            0 | R_LARCH_RELAX => return Ok(()),
            R_LARCH_ADD6 | R_LARCH_SUB6 => {
                let value = if k == R_LARCH_ADD6 {
                    target
                } else {
                    target.wrapping_neg()
                };
                return unsafe {
                    m.update_value::<u8>(place, |old| {
                        (old & 0xc0) | (old.wrapping_add(value as u8) & 0x3f)
                    })
                };
            }
            R_LARCH_ADD32 | R_LARCH_SUB32 => {
                let value = if k == R_LARCH_ADD32 {
                    target
                } else {
                    target.wrapping_neg()
                };
                return unsafe {
                    m.update_value::<u32>(place, |old| old.wrapping_add(value as u32))
                };
            }
            R_LARCH_32 => {
                return unsafe {
                    m.write_value(place, u32::try_from(target).map_err(|_| ctx.overflow(rel))?)
                };
            }
            R_LARCH_64 => return unsafe { m.write_value(place, target) },
            R_LARCH_32_PCREL => {
                return unsafe {
                    m.write_value(place, i32::try_from(delta).map_err(|_| ctx.overflow(rel))?)
                };
            }
            R_LARCH_64_PCREL => return unsafe { m.write_value(place, delta as i64) },
            R_LARCH_ABS_HI20 => (0x01ff_ffe0, ((target >> 12) as u32) << 5),
            R_LARCH_ABS64_LO20 => (0x01ff_ffe0, ((target >> 32) as u32) << 5),
            R_LARCH_ABS64_HI12 => (0x003f_fc00, ((target >> 52) as u32) << 10),
            R_LARCH_PCALA_HI20 | R_LARCH_GOT_PC_HI20 => {
                let pages = ((i128::from(target) + 0x800) >> 12) - (place.get() >> 12) as i128;
                if !(-(1 << 19)..(1 << 19)).contains(&pages) {
                    return Err(ctx.overflow(rel));
                }
                (0x01ff_ffe0, (pages as u32) << 5)
            }
            R_LARCH_PCALA_LO12 if unsafe { m.read_value::<u32>(place)? } >> 26 == 0x13 => {
                if target & 3 != 0 {
                    return Err(ctx.overflow(rel));
                }
                let low = (((target as u32) << 20) as i32) >> 22;
                (0x03ff_fc00, (low as u32) << 10)
            }
            R_LARCH_ABS_LO12 | R_LARCH_PCALA_LO12 | R_LARCH_GOT_PC_LO12 => {
                (0x003f_fc00, (target as u32) << 10)
            }
            R_LARCH_B16 | R_LARCH_B21 | R_LARCH_B26 => {
                let bits = match k {
                    R_LARCH_B16 => 16,
                    R_LARCH_B21 => 21,
                    _ => 26,
                };
                let bound = 1i128 << (bits + 1);
                if delta & 3 != 0 || !(-bound..bound).contains(&delta) {
                    return Err(ctx.overflow(rel));
                }
                let words = (delta >> 2) as u32;
                let high_mask = (1 << (bits - 16)) - 1;
                (
                    0x03ff_fc00 | high_mask,
                    (words << 10) | ((words >> 16) & high_mask),
                )
            }
            R_LARCH_CALL36 => {
                let rounded = delta + 0x20000;
                if delta & 3 != 0 || !(-(1 << 37)..(1 << 37)).contains(&rounded) {
                    return Err(ctx.overflow(rel));
                }
                let low = (delta as u32 >> 2) & 0xffff;
                unsafe {
                    m.update_value::<u32>(place.wrapping_add_signed(4), |i| {
                        (i & !0x03ff_fc00) | (low << 10)
                    })?;
                }
                (0x01ff_ffe0, ((rounded >> 18) as u32) << 5)
            }
            _ => return Err(ctx.unsupported(rel)),
        };
        unsafe { m.update_value::<u32>(place, |i| (i & !mask) | (bits & mask)) }
    }
}
