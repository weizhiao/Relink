use crate::elf::{Elf32Layout, ElfRela};

unsafe extern "C" fn fixup(runtime: usize, rela_offset: usize) -> usize {
    unsafe { crate::lazy::dl_fixup(runtime, rela_offset / size_of::<ElfRela<Elf32Layout>>()) }
}

// The windowed PLT stub already executed ENTRY with a 32-byte frame. Its a10
// and a11 are the fixup arguments. CALLX8 leaves the caller's a2..a7 intact.
#[cfg(target_feature = "windowed")]
#[unsafe(naked)]
pub(crate) extern "C" fn dl_runtime_resolve() {
    core::arch::naked_asm!(
        "movi a8, {fixup}",
        "callx8 a8",
        // Reconstruct the target's frame from its ENTRY imm12.
        // Skip that instruction so the register window rotates only once.
        "l32i a9, a10, 0",
        "extui a9, a9, {imm_shift}, 12",
        "slli a9, a9, 3",
        "addi a8, sp, 32",
        "sub a9, a8, a9",
        "movsp sp, a9",
        "addi a10, a10, 3",
        "jx a10",
        imm_shift = const if cfg!(target_endian = "little") { 12 } else { 8 },
        fixup = sym fixup,
    )
}

// CALL0 has no register windows. Preserve the return address and the six
// argument registers across fixup, then tail-call the normal function entry.
#[cfg(not(target_feature = "windowed"))]
#[unsafe(naked)]
pub(crate) extern "C" fn dl_runtime_resolve() {
    core::arch::naked_asm!(
        "addi sp, sp, -32",
        "s32i a0, sp, 0",
        "s32i a2, sp, 4",
        "s32i a3, sp, 8",
        "s32i a4, sp, 12",
        "s32i a5, sp, 16",
        "s32i a6, sp, 20",
        "s32i a7, sp, 24",
        "mov a2, a10",
        "mov a3, a11",
        "movi a8, {fixup}",
        "callx0 a8",
        "mov a8, a2",
        "l32i a7, sp, 24",
        "l32i a6, sp, 20",
        "l32i a5, sp, 16",
        "l32i a4, sp, 12",
        "l32i a3, sp, 8",
        "l32i a2, sp, 4",
        "l32i a0, sp, 0",
        "addi sp, sp, 32",
        "jx a8",
        fixup = sym fixup,
    )
}
