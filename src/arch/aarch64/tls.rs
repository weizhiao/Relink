use crate::arch::TlsDescResolvers;

pub(super) const RESOLVERS: TlsDescResolvers = TlsDescResolvers {
    static_resolver: Some(static_resolver as *const ()),
    dynamic_resolver: dynamic_resolver as *const (),
    undefweak_resolver: undefweak_resolver as *const (),
};

#[inline(always)]
pub(crate) unsafe fn get_thread_pointer() -> *mut u8 {
    let tp: *mut u8;
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp);
    }
    tp
}

#[unsafe(naked)]
extern "C" fn static_resolver() {
    core::arch::naked_asm!("ldr x0, [x0, #8]", "ret");
}

#[unsafe(naked)]
extern "C" fn undefweak_resolver() {
    core::arch::naked_asm!(
        "ldr x0, [x0, #8]",
        "mrs x1, tpidr_el0",
        "sub x0, x0, x1",
        "ret"
    );
}

#[unsafe(naked)]
extern "C" fn dynamic_resolver() {
    core::arch::naked_asm!(
        "
        // The nested ABI call may overwrite even the high halves of q8-q15.
        sub sp, sp, #672
        stp x1, x2, [sp, #0]
        stp x3, x4, [sp, #16]
        stp x5, x6, [sp, #32]
        stp x7, x8, [sp, #48]
        stp x9, x10, [sp, #64]
        stp x11, x12, [sp, #80]
        stp x13, x14, [sp, #96]
        stp x15, x16, [sp, #112]
        stp x17, x18, [sp, #128]
        str x30,      [sp, #144]
        stp q0, q1, [sp, #160]
        stp q2, q3, [sp, #192]
        stp q4, q5, [sp, #224]
        stp q6, q7, [sp, #256]
        stp q8, q9, [sp, #288]
        stp q10, q11, [sp, #320]
        stp q12, q13, [sp, #352]
        stp q14, q15, [sp, #384]
        stp q16, q17, [sp, #416]
        stp q18, q19, [sp, #448]
        stp q20, q21, [sp, #480]
        stp q22, q23, [sp, #512]
        stp q24, q25, [sp, #544]
        stp q26, q27, [sp, #576]
        stp q28, q29, [sp, #608]
        stp q30, q31, [sp, #640]

        ldr x1, [x0, #8]
        ldr x16, [x1]
        add x0, x1, #8
        blr x16
        mrs x1, tpidr_el0
        sub x0, x0, x1

        ldp q30, q31, [sp, #640]
        ldp q28, q29, [sp, #608]
        ldp q26, q27, [sp, #576]
        ldp q24, q25, [sp, #544]
        ldp q22, q23, [sp, #512]
        ldp q20, q21, [sp, #480]
        ldp q18, q19, [sp, #448]
        ldp q16, q17, [sp, #416]
        ldp q14, q15, [sp, #384]
        ldp q12, q13, [sp, #352]
        ldp q10, q11, [sp, #320]
        ldp q8, q9, [sp, #288]
        ldp q6, q7, [sp, #256]
        ldp q4, q5, [sp, #224]
        ldp q2, q3, [sp, #192]
        ldp q0, q1, [sp, #160]
        ldr x30,      [sp, #144]
        ldp x17, x18, [sp, #128]
        ldp x15, x16, [sp, #112]
        ldp x13, x14, [sp, #96]
        ldp x11, x12, [sp, #80]
        ldp x9, x10, [sp, #64]
        ldp x7, x8, [sp, #48]
        ldp x5, x6, [sp, #32]
        ldp x3, x4, [sp, #16]
        ldp x1, x2, [sp, #0]
        add sp, sp, #672
        ret
        ",
    )
}
