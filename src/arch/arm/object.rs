use super::ArmArch;
use crate::{
    Result,
    elf::{ElfRelType, ElfRelocationType},
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext, SlotKind},
};
use elf::abi::*;

impl ObjectBackend<Self> for ArmArch {
    const PLT_ENTRY_SIZE: usize = 16;
    fn required_slots(kind: ElfRelocationType) -> SlotKind {
        match kind.raw() {
            R_ARM_PC24 | R_ARM_CALL | R_ARM_JUMP24 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
                SlotKind::Plt
            }
            R_ARM_BASE_PREL | R_ARM_BASE_BREL | R_ARM_GOT_PREL => SlotKind::Got,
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
        if matches!(k, R_ARM_NONE | R_ARM_V4BX) {
            return Ok(());
        }
        let m = ctx.memory();
        let insn = unsafe { m.read_value::<u32>(place)? };
        let sym = ctx.symbol_addr(rel.r_symbol()).get() as u32;
        let pc = place.get() as u32;
        let delta = sym.wrapping_sub(pc);
        let v = match k {
            R_ARM_ABS32 | R_ARM_TARGET1 => sym.wrapping_add(insn),
            R_ARM_REL32 => delta.wrapping_add(insn),
            R_ARM_BASE_PREL => (ctx.got_base().get() as u32)
                .wrapping_sub(pc)
                .wrapping_add(insn),
            R_ARM_GOTOFF32 => sym
                .wrapping_sub(ctx.got_base().get() as u32)
                .wrapping_add(insn),
            R_ARM_BASE_BREL | R_ARM_GOT_PREL => {
                let base = if k == R_ARM_GOT_PREL {
                    pc
                } else {
                    ctx.got_base().get() as u32
                };
                (ctx.got(rel.r_symbol())?.get() as u32)
                    .wrapping_sub(base)
                    .wrapping_add(insn)
            }
            R_ARM_PREL31 => {
                let a = ((insn << 1) as i32) >> 1;
                let v = delta.wrapping_add_signed(a) as i32;
                if !(-(1 << 30)..(1 << 30)).contains(&v) {
                    return Err(ctx.overflow(rel));
                }
                (insn & 0x8000_0000) | (v as u32 & 0x7fff_ffff)
            }
            R_ARM_PC24 | R_ARM_CALL | R_ARM_JUMP24 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
                let thumb = matches!(k, R_ARM_THM_CALL | R_ARM_THM_JUMP24);
                let a = if thumb {
                    thumb_branch_addend(insn)
                } else {
                    ((insn << 8) as i32) >> 6
                };
                let bound = if thumb { 1 << 24 } else { 1 << 25 };
                let mut off = (sym & !1).wrapping_sub(pc).wrapping_add_signed(a) as i32;
                if thumb != (sym & 1 != 0) || !(-bound..bound).contains(&off) {
                    let stub = ctx.plt(rel.r_symbol())?;
                    // ARM and Thumb callers enter the same veneer at offsets 0 and 8.
                    unsafe {
                        m.write_value(stub, [0xe51f_f004u32, sym, 0xf000_f8df, sym])?;
                    }
                    off = (stub.get() as u32 + if thumb { 8 } else { 0 })
                        .wrapping_sub(pc)
                        .wrapping_add_signed(a) as i32;
                }
                if !(-bound..bound).contains(&off) || off & (if thumb { 1 } else { 3 }) != 0 {
                    return Err(ctx.overflow(rel));
                }
                if thumb {
                    thumb_branch(insn, off as u32, k == R_ARM_THM_CALL)
                } else {
                    let opcode = if insn >> 28 == 15 && k == R_ARM_CALL {
                        0xeb00_0000
                    } else {
                        insn & 0xff00_0000
                    };
                    opcode | ((off as u32 >> 2) & 0x00ff_ffff)
                }
            }
            R_ARM_MOVW_ABS_NC
            | R_ARM_MOVT_ABS
            | R_ARM_MOVW_PREL_NC
            | R_ARM_MOVT_PREL
            | R_ARM_THM_MOVW_ABS_NC
            | R_ARM_THM_MOVT_ABS
            | R_ARM_THM_MOVW_PREL_NC
            | R_ARM_THM_MOVT_PREL => {
                let thumb = k >= R_ARM_THM_MOVW_ABS_NC;
                let imm = if thumb {
                    ((insn & 15) << 12)
                        | ((insn & 0x400) << 1)
                        | ((insn >> 20) & 0x700)
                        | ((insn >> 16) & 255)
                } else {
                    ((insn >> 4) & 0xf000) | (insn & 0xfff)
                };
                let base = if matches!(
                    k,
                    R_ARM_MOVW_PREL_NC
                        | R_ARM_MOVT_PREL
                        | R_ARM_THM_MOVW_PREL_NC
                        | R_ARM_THM_MOVT_PREL
                ) {
                    delta
                } else {
                    sym
                };
                let val = base.wrapping_add_signed(i32::from(imm as i16));
                let imm = if matches!(
                    k,
                    R_ARM_MOVT_ABS | R_ARM_MOVT_PREL | R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVT_PREL
                ) {
                    val >> 16
                } else {
                    val & 0xffff
                };
                if thumb {
                    (insn & !0x70ff_040f)
                        | (imm >> 12)
                        | ((imm & 0x800) >> 1)
                        | ((imm & 0x700) << 20)
                        | ((imm & 255) << 16)
                } else {
                    (insn & !0x000f_0fff) | ((imm & 0xf000) << 4) | (imm & 0xfff)
                }
            }
            _ => return Err(ctx.unsupported(rel)),
        };
        unsafe { m.write_value(place, v) }
    }
}

fn thumb_branch_addend(insn: u32) -> i32 {
    let s = (insn >> 10) & 1;
    let i1 = 1 ^ s ^ ((insn >> 29) & 1);
    let i2 = 1 ^ s ^ ((insn >> 27) & 1);
    let bits =
        (s << 24) | (i1 << 23) | (i2 << 22) | ((insn & 0x3ff) << 12) | ((insn >> 15) & 0xffe);
    ((bits << 7) as i32) >> 7
}

fn thumb_branch(insn: u32, off: u32, link: bool) -> u32 {
    let s = (off >> 24) & 1;
    let j1 = 1 ^ s ^ ((off >> 23) & 1);
    let j2 = 1 ^ s ^ ((off >> 22) & 1);
    let upper = if link { 0xd000 } else { 0x9000 };
    (insn & 0xf800)
        | (s << 10)
        | ((off >> 12) & 0x3ff)
        | ((upper | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7ff)) << 16)
}
