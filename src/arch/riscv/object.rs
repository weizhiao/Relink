use crate::{
    ByteRepr, RelocReason, Result,
    elf::{ElfLayout, ElfRelEntry, ElfRelType, ElfRela, ElfRelocationType, ElfWord},
    memory::{ImageMemory, ImageMemoryExt, VmAddr, VmOffset},
    object::{ObjectBackend, ObjectContext, ObjectSections, SlotKind, section_entries},
    relocation::RelocationArch,
};
use elf::abi::*;
use hashbrown::HashMap;

#[derive(Copy, Clone)]
enum ImmType {
    U,
    I,
    S,
    B,
    J,
    CB,
    CJ,
}

trait WrappingRelocWord: ByteRepr {
    fn trunc_from_usize(val: usize) -> Self;
    fn wrapping_add(self, rhs: Self) -> Self;
    fn wrapping_sub(self, rhs: Self) -> Self;
}

macro_rules! impl_wrapping_reloc_word {
    ($($ty:ty),* $(,)?) => {
        $(
            impl WrappingRelocWord for $ty {
                #[inline]
                fn trunc_from_usize(val: usize) -> Self {
                    val as Self
                }

                #[inline]
                fn wrapping_add(self, rhs: Self) -> Self {
                    self.wrapping_add(rhs)
                }

                #[inline]
                fn wrapping_sub(self, rhs: Self) -> Self {
                    self.wrapping_sub(rhs)
                }
            }
        )*
    };
}

impl_wrapping_reloc_word!(u8, u16, u32, u64);

#[derive(Clone, Copy)]
struct Hi20Relocation {
    symbol: usize,
    addend: isize,
    r_type: u32,
}

/// Per-object state for RISC-V ELF32 and ELF64 relocations.
#[derive(Default)]
pub struct RiscVObject {
    hi20_cache: HashMap<VmAddr, Hi20Relocation>,
}

impl<A, L> ObjectBackend<A> for RiscVObject
where
    L: ElfLayout,
    A: RelocationArch<Layout = L, Relocation = ElfRela<L>>,
{
    const PLT_ENTRY_SIZE: usize = 16;
    fn prepare(
        &mut self,
        helper: &ObjectContext<'_, A>,
        sections: &ObjectSections<A::Layout>,
    ) -> Result<()> {
        for (target, relocation_shdr) in sections.relocation_sections() {
            let rels =
                section_entries::<A::Layout, ElfRelType<A>, _>(helper.memory(), relocation_shdr)?;
            for rel in rels {
                let r_type = rel.r_type().raw();
                if r_type == R_RISCV_PCREL_HI20 || r_type == R_RISCV_GOT_HI20 {
                    let place = VmAddr::new(target.sh_addr()) + rel.r_offset();
                    let addend = if r_type == R_RISCV_GOT_HI20 {
                        0
                    } else {
                        rel.r_addend()
                    };
                    self.hi20_cache.insert(
                        place,
                        Hi20Relocation {
                            symbol: rel.r_symbol(),
                            addend,
                            r_type,
                        },
                    );
                }
            }
        }

        Ok(())
    }

    unsafe fn relocate(
        &mut self,
        helper: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        place: VmAddr,
    ) -> Result<()> {
        let r_type = rel.r_type().raw();
        let addend = rel.r_addend();

        match r_type {
            R_RISCV_NONE | R_RISCV_RELAX => {}
            R_RISCV_64 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                unsafe {
                    helper
                        .memory()
                        .write_value(place, sym.wrapping_add_signed(addend).get() as u64)?
                };
            }
            R_RISCV_32 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = u32::try_from(sym.wrapping_add_signed(addend).get())
                    .map_err(|_| helper.reloc_error(rel, RelocReason::ValueOutOfRange))?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_RISCV_32_PCREL => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = i32::try_from(
                    sym.wrapping_add_signed(addend).get() as i128 - place.get() as i128,
                )
                .map_err(|_| helper.reloc_error(rel, RelocReason::ValueOutOfRange))?;
                unsafe { helper.memory().write_value(place, value)? };
            }
            R_RISCV_BRANCH => {
                let off = branch_offset(helper, addend, place, rel, 4096)?;
                unsafe {
                    helper.memory().update_value::<u32>(place, |insn| {
                        Self::encode_imm(insn, off, ImmType::B)
                    })?
                };
            }
            R_RISCV_JAL => {
                let off = branch_offset(helper, addend, place, rel, 1 << 20)?;
                unsafe {
                    helper.memory().update_value::<u32>(place, |insn| {
                        Self::encode_imm(insn, off, ImmType::J)
                    })?
                };
            }
            R_RISCV_CALL | R_RISCV_CALL_PLT => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let mut target = sym;
                let direct_off = signed_offset(target, addend, place);
                if r_type == R_RISCV_CALL_PLT
                    && !(-(1i64 << 31)..(1i64 << 31)).contains(&direct_off)
                {
                    target = Self::ensure_plt_entry(helper, rel)?;
                }

                let off = signed_offset(target, addend, place);
                if !(-(1i64 << 31)..(1i64 << 31)).contains(&off) {
                    return Err(helper.reloc_error(rel, RelocReason::ValueOutOfRange));
                }
                Self::write_auipc_pair(helper.memory(), place, off)?;
            }
            R_RISCV_GOT_HI20 => {
                if addend != 0 {
                    return Err(helper.reloc_error(rel, RelocReason::Unsupported));
                }
                let got_addr = helper.got(rel.r_symbol())?;
                let hi20 = (got_addr.get() as i64 - place.get() as i64 + 0x800) >> 12;
                unsafe {
                    helper.memory().update_value::<u32>(place, |insn| {
                        Self::encode_imm(insn, hi20, ImmType::U)
                    })?
                };
            }
            R_RISCV_PCREL_HI20 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let off = signed_offset(sym, addend, place);
                let hi20 = (off + 0x800) >> 12;
                unsafe {
                    helper.memory().update_value::<u32>(place, |insn| {
                        Self::encode_imm(insn, hi20, ImmType::U)
                    })?
                };
            }
            R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
                let lo12 = self.resolve_pcrel_lo12(helper, rel, addend)?;
                let imm_type = if r_type == R_RISCV_PCREL_LO12_I {
                    ImmType::I
                } else {
                    ImmType::S
                };
                unsafe {
                    helper
                        .memory()
                        .update_value::<u32>(place, |insn| Self::encode_imm(insn, lo12, imm_type))?
                };
            }
            R_RISCV_HI20 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let hi20 = (sym.wrapping_add_signed(addend).get() as i64 + 0x800) >> 12;
                unsafe {
                    helper.memory().update_value::<u32>(place, |insn| {
                        Self::encode_imm(insn, hi20, ImmType::U)
                    })?
                };
            }
            R_RISCV_LO12_I | R_RISCV_LO12_S => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let lo12 = sym.wrapping_add_signed(addend).get() as i64 & 0xfff;
                let imm_type = if r_type == R_RISCV_LO12_I {
                    ImmType::I
                } else {
                    ImmType::S
                };
                unsafe {
                    helper
                        .memory()
                        .update_value::<u32>(place, |insn| Self::encode_imm(insn, lo12, imm_type))?
                };
            }
            R_RISCV_ADD8 | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8
            | R_RISCV_SUB16 | R_RISCV_SUB32 | R_RISCV_SUB64 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = sym.wrapping_add_signed(addend).get();
                let is_add = matches!(
                    r_type,
                    R_RISCV_ADD8 | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64
                );
                match r_type {
                    R_RISCV_ADD8 | R_RISCV_SUB8 => {
                        Self::apply_wrapping_arith::<u8, _>(helper.memory(), place, value, is_add)?
                    }
                    R_RISCV_ADD16 | R_RISCV_SUB16 => {
                        Self::apply_wrapping_arith::<u16, _>(helper.memory(), place, value, is_add)?
                    }
                    R_RISCV_ADD32 | R_RISCV_SUB32 => {
                        Self::apply_wrapping_arith::<u32, _>(helper.memory(), place, value, is_add)?
                    }
                    R_RISCV_ADD64 | R_RISCV_SUB64 => {
                        Self::apply_wrapping_arith::<u64, _>(helper.memory(), place, value, is_add)?
                    }
                    _ => unreachable!(),
                }
            }
            R_RISCV_SUB6 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = sym.wrapping_add_signed(addend).get() as u8;
                unsafe {
                    helper.memory().update_value::<u8>(place, |old| {
                        (old & 0xc0) | ((old & 0x3f).wrapping_sub(value) & 0x3f)
                    })?
                };
            }
            R_RISCV_SET6 => {
                let sym = helper.symbol_addr(rel.r_symbol());
                let value = sym.wrapping_add_signed(addend).get() as u8;
                unsafe {
                    helper
                        .memory()
                        .update_value::<u8>(place, |old| (old & 0xc0) | (value & 0x3f))?
                };
            }
            R_RISCV_SET8 => Self::write_truncated::<u8, A>(helper, rel, addend, place)?,
            R_RISCV_SET16 => Self::write_truncated::<u16, A>(helper, rel, addend, place)?,
            R_RISCV_SET32 => Self::write_truncated::<u32, A>(helper, rel, addend, place)?,
            R_RISCV_RVC_BRANCH => {
                let off = branch_offset(helper, addend, place, rel, 256)?;
                unsafe {
                    helper.memory().update_value::<u16>(place, |insn| {
                        Self::encode_imm(u32::from(insn), off, ImmType::CB) as u16
                    })?
                };
            }
            R_RISCV_RVC_JUMP => {
                let off = branch_offset(helper, addend, place, rel, 2048)?;
                unsafe {
                    helper.memory().update_value::<u16>(place, |insn| {
                        Self::encode_imm(u32::from(insn), off, ImmType::CJ) as u16
                    })?
                };
            }
            _ => return Err(helper.reloc_error(rel, RelocReason::Unsupported)),
        }

        Ok(())
    }

    #[inline]
    fn required_slots(kind: ElfRelocationType) -> SlotKind {
        match kind.raw() {
            R_RISCV_GOT_HI20 => SlotKind::Got,
            R_RISCV_CALL_PLT => SlotKind::GotPlt,
            _ => SlotKind::None,
        }
    }
}

impl RiscVObject {
    fn ensure_plt_entry<A: RelocationArch>(
        helper: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
    ) -> Result<VmAddr> {
        let stub = helper.plt(rel.r_symbol())?;
        let got = helper.got(rel.r_symbol())?;
        let offset = i64::from(
            i32::try_from(got.get() as i128 - stub.get() as i128)
                .map_err(|_| helper.overflow(rel))?,
        );
        let load = if <A::Layout as ElfLayout>::Word::BITS == 32 {
            0x000e_2e03
        } else {
            0x000e_3e03
        };
        let code = [
            Self::encode_imm(0x0000_0e17, (offset + 0x800) >> 12, ImmType::U),
            Self::encode_imm(load, offset, ImmType::I),
            0x000e_0367,
            0x0000_0013,
        ];
        unsafe {
            helper.memory().write_value(stub, code)?;
        }
        Ok(stub)
    }

    fn resolve_pcrel_lo12<A: RelocationArch>(
        &self,
        helper: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        addend: isize,
    ) -> Result<i64> {
        let auipc_addr = helper.symbol_addr(rel.r_symbol());
        let Some(hi20) = self.hi20_cache.get(&auipc_addr).copied() else {
            return Err(helper.reloc_error(rel, RelocReason::Unsupported));
        };

        let off = if hi20.r_type == R_RISCV_GOT_HI20 {
            let got_addr = helper.got(hi20.symbol)?;
            got_addr.get() as i64 - auipc_addr.get() as i64
        } else {
            let sym = helper.symbol_addr(hi20.symbol);
            let target = sym
                .wrapping_add_signed(hi20.addend)
                .wrapping_add_signed(addend);
            target.get() as i64 - auipc_addr.get() as i64
        };

        let hi20 = (off + 0x800) >> 12;
        Ok(off - (hi20 << 12))
    }

    fn write_auipc_pair<Memory>(segments: &Memory, place: VmAddr, off: i64) -> Result<()>
    where
        Memory: ImageMemory + ?Sized,
    {
        let hi20 = (off + 0x800) >> 12;
        let lo12 = off & 0xfff;
        unsafe {
            segments.update_value::<u32>(place, |insn| Self::encode_imm(insn, hi20, ImmType::U))?;
            segments.update_value::<u32>(place.wrapping_add(VmOffset::new(4)), |insn| {
                Self::encode_imm(insn, lo12, ImmType::I)
            })?;
        }
        Ok(())
    }

    fn apply_wrapping_arith<T, Memory>(
        segments: &Memory,
        place: VmAddr,
        value: usize,
        is_add: bool,
    ) -> Result<()>
    where
        T: WrappingRelocWord,
        Memory: ImageMemory + ?Sized,
    {
        unsafe {
            segments.update_value::<T>(place, |old| {
                let rhs = T::trunc_from_usize(value);
                if is_add {
                    old.wrapping_add(rhs)
                } else {
                    old.wrapping_sub(rhs)
                }
            })?
        };
        Ok(())
    }

    fn write_truncated<T: WrappingRelocWord, A: RelocationArch>(
        helper: &ObjectContext<'_, A>,
        rel: &ElfRelType<A>,
        addend: isize,
        place: VmAddr,
    ) -> Result<()> {
        let sym = helper.symbol_addr(rel.r_symbol());
        unsafe {
            helper.memory().write_value(
                place,
                T::trunc_from_usize(sym.wrapping_add_signed(addend).get()),
            )?
        };
        Ok(())
    }

    #[inline]
    fn encode_imm(insn: u32, val: i64, ty: ImmType) -> u32 {
        match ty {
            ImmType::U => (insn & 0xfff) | ((val as u32) << 12),
            ImmType::I => (insn & 0xfffff) | (((val & 0xfff) as u32) << 20),
            ImmType::S => {
                let imm11_5 = ((val >> 5) & 0x7f) as u32;
                let imm4_0 = (val & 0x1f) as u32;
                (insn & 0x1fff07f) | (imm11_5 << 25) | (imm4_0 << 7)
            }
            ImmType::B => {
                let imm12 = ((val >> 12) & 0x1) as u32;
                let imm10_5 = ((val >> 5) & 0x3f) as u32;
                let imm4_1 = ((val >> 1) & 0xf) as u32;
                let imm11 = ((val >> 11) & 0x1) as u32;
                (insn & 0x1fff07f) | (imm12 << 31) | (imm10_5 << 25) | (imm4_1 << 8) | (imm11 << 7)
            }
            ImmType::J => {
                let imm20 = ((val >> 20) & 0x1) as u32;
                let imm10_1 = ((val >> 1) & 0x3ff) as u32;
                let imm11 = ((val >> 11) & 0x1) as u32;
                let imm19_12 = ((val >> 12) & 0xff) as u32;
                (insn & 0xfff) | (imm20 << 31) | (imm10_1 << 21) | (imm11 << 20) | (imm19_12 << 12)
            }
            ImmType::CB => {
                let imm8 = ((val >> 8) & 0x1) as u16;
                let imm4_3 = ((val >> 3) & 0x3) as u16;
                let imm7_6 = ((val >> 6) & 0x3) as u16;
                let imm2_1 = ((val >> 1) & 0x3) as u16;
                let imm5 = ((val >> 5) & 0x1) as u16;
                u32::from(
                    ((insn as u16) & 0xe383)
                        | (imm8 << 12)
                        | (imm4_3 << 10)
                        | (imm7_6 << 5)
                        | (imm2_1 << 3)
                        | (imm5 << 2),
                )
            }
            ImmType::CJ => {
                let imm11 = ((val >> 11) & 0x1) as u16;
                let imm4 = ((val >> 4) & 0x1) as u16;
                let imm9_8 = ((val >> 8) & 0x3) as u16;
                let imm10 = ((val >> 10) & 0x1) as u16;
                let imm6 = ((val >> 6) & 0x1) as u16;
                let imm7 = ((val >> 7) & 0x1) as u16;
                let imm3_1 = ((val >> 1) & 0x7) as u16;
                let imm5 = ((val >> 5) & 0x1) as u16;
                u32::from(
                    ((insn as u16) & 0xe003)
                        | (imm11 << 12)
                        | (imm4 << 11)
                        | (imm9_8 << 9)
                        | (imm10 << 8)
                        | (imm6 << 7)
                        | (imm7 << 6)
                        | (imm3_1 << 3)
                        | (imm5 << 2),
                )
            }
        }
    }
}

fn signed_offset(target: VmAddr, addend: isize, place: VmAddr) -> i64 {
    (target.get() as i128 + addend as i128 - place.get() as i128) as i64
}

fn branch_offset<A: RelocationArch>(
    helper: &ObjectContext<'_, A>,
    addend: isize,
    place: VmAddr,
    rel: &ElfRelType<A>,
    range: i64,
) -> Result<i64> {
    let sym = helper.symbol_addr(rel.r_symbol());
    let off = signed_offset(sym, addend, place);
    if off & 1 != 0 || off < -range || off >= range {
        return Err(helper.reloc_error(rel, RelocReason::ValueOutOfRange));
    }
    Ok(off)
}
