use super::{
    XtensaArch,
    relocation::{R_XTENSA_32, R_XTENSA_PLT},
};
use crate::{
    Result,
    elf::ElfRelType,
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext},
};

const R_XTENSA_ASM_EXPAND: u32 = 11;
const R_XTENSA_32_PCREL: u32 = 14;
const R_XTENSA_SLOT0_OP: u32 = 20;

impl ObjectBackend<Self> for XtensaArch {
    unsafe fn relocate(
        &mut self,
        ctx: &ObjectContext<'_, Self>,
        rel: &ElfRelType<Self>,
        place: VmAddr,
    ) -> Result<()> {
        let target = ctx
            .symbol_addr(rel.r_symbol())
            .wrapping_add_signed(rel.r_addend())
            .get() as u32;
        let pc = place.get() as u32;
        let mem = ctx.memory();
        match rel.r_type().raw() {
            0 | R_XTENSA_ASM_EXPAND => Ok(()),
            // Xtensa permits an additional in-place addend in a 32-bit absolute relocation.
            R_XTENSA_32 => unsafe {
                mem.update_value::<u32>(place, |word| word.wrapping_add(target))
            },
            R_XTENSA_PLT => unsafe { mem.write_value(place, target) },
            R_XTENSA_32_PCREL => unsafe { mem.write_value(place, target.wrapping_sub(pc)) },
            R_XTENSA_SLOT0_OP => {
                let offset = target.wrapping_sub(pc.wrapping_add(4)) as i32;
                let first = unsafe { mem.read_value::<u8>(place)? };
                // BEQZ.N / BNEZ.N are two bytes, including at the end of a section.
                if first & 0x8f == 0x8c {
                    if !(0..64).contains(&offset) {
                        return Err(ctx.overflow(rel));
                    }
                    let imm = offset as u16;
                    return unsafe {
                        mem.update_value::<u16>(place, |i| {
                            (i & 0x0fcf) | (imm & 0x30) | ((imm & 0xf) << 12)
                        })
                    };
                }
                let mut bytes = unsafe { mem.read_value::<[u8; 3]>(place)? };
                let insn = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
                let value = if insn & 15 == 1 {
                    // L32R uses the preceding 256 KiB of word-aligned literals.
                    let offset = target.wrapping_sub(pc.wrapping_add(3) & !3) as i32;
                    if offset & 3 != 0 || !(-262144..0).contains(&offset) {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 255) | ((offset as u32 >> 2) << 8)
                } else if insn & 15 == 5 {
                    // CALL0, CALL4, CALL8, CALL12
                    let offset = target.wrapping_sub((pc & !3).wrapping_add(4)) as i32;
                    if offset & 3 != 0 || !(-524288..524288).contains(&offset) {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 63) | ((offset as u32 >> 2) << 6)
                } else if insn & 63 == 6 {
                    // J
                    if !(-131072..131072).contains(&offset) {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 63) | ((offset as u32) << 6)
                } else if first & 0x3f == 0x16 {
                    // BEQZ, BNEZ, BGEZ and BLTZ have a signed 12-bit displacement.
                    if !(-2048..2048).contains(&offset) {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 0xfff) | ((offset as u32) << 12)
                } else if first & 0xf == 7 || first & 0x3f == 0x26 || matches!(first, 0xb6 | 0xf6) {
                    if i8::try_from(offset).is_err() {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 0xffff) | ((offset as u32) << 16)
                } else if first == 0x76 && matches!(insn >> 12 & 15, 8..=10) {
                    // LOOP, LOOPNEZ and LOOPGTZ can only branch forward.
                    if u8::try_from(offset).is_err() {
                        return Err(ctx.overflow(rel));
                    }
                    (insn & 0xffff) | ((offset as u32) << 16)
                } else {
                    return Err(ctx.unsupported(rel));
                };
                bytes.copy_from_slice(&value.to_le_bytes()[..3]);
                unsafe { mem.write_value(place, bytes) }
            }
            _ => Err(ctx.unsupported(rel)),
        }
    }
}
