use super::X86Arch;
use crate::{
    Result,
    elf::{ElfRelType, ElfRelocationType},
    memory::{ImageMemoryExt, VmAddr},
    object::{ObjectBackend, ObjectContext, SlotKind},
};

const R_386_32: u32 = 1;
const R_386_PC32: u32 = 2;
const R_386_GOT32: u32 = 3;
const R_386_PLT32: u32 = 4;
const R_386_GOTOFF: u32 = 9;
const R_386_GOTPC: u32 = 10;
const R_386_GOT32X: u32 = 43;

impl ObjectBackend<Self> for X86Arch {
    fn required_slots(kind: ElfRelocationType) -> SlotKind {
        match kind.raw() {
            R_386_GOT32 | R_386_GOT32X | R_386_GOTPC => SlotKind::Got,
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
        if kind == 0 {
            return Ok(());
        }
        let symbol = ctx.symbol_addr(rel.r_symbol()).get() as u32;
        let base = ctx.got_base().get() as u32;
        let place32 = place.get() as u32;
        let value = match kind {
            R_386_32 => symbol,
            R_386_PC32 | R_386_PLT32 => symbol.wrapping_sub(place32),
            R_386_GOTPC => base.wrapping_sub(place32),
            R_386_GOTOFF => symbol.wrapping_sub(base),
            R_386_GOT32 | R_386_GOT32X => {
                (ctx.got(rel.r_symbol())?.get() as u32).wrapping_sub(base)
            }
            _ => return Err(ctx.unsupported(rel)),
        };
        unsafe {
            ctx.memory()
                .update_value::<u32>(place, |a| value.wrapping_add(a))
        }
    }
}
