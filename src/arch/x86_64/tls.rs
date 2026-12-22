use crate::arch::TlsDescResolvers;

pub(super) const RESOLVERS: TlsDescResolvers = TlsDescResolvers {
    static_resolver: Some(static_resolver as *const ()),
    dynamic_resolver: dynamic_resolver as *const (),
    undefweak_resolver: undefweak_resolver as *const (),
};

pub(crate) unsafe fn get_thread_pointer() -> *mut u8 {
    let tp: *mut u8;
    unsafe {
        core::arch::asm!("mov {}, fs:0", out(reg) tp);
    }
    tp
}

#[unsafe(naked)]
extern "C" fn static_resolver() {
    core::arch::naked_asm!("mov rax, [rax + 8]", "ret");
}

#[unsafe(naked)]
extern "C" fn undefweak_resolver() {
    core::arch::naked_asm!("mov rax, [rax + 8]", "sub rax, fs:0", "ret");
}

// Cache the OS-enabled XSAVE area size. Zero means uninitialized and 512
// selects FXSAVE. Concurrent first calls store the same value.
static STATE_SIZE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

// Preserve x87, SSE, AVX, MPX bounds, AVX-512, AMX and APX where enabled.
// XSAVE and XRSTOR intersect the mask with XCR0.
const STATE_MASK: u32 = 0xe00ef;

#[unsafe(naked)]
extern "C" fn dynamic_resolver() {
    core::arch::naked_asm!(
        "
        push rdi
        push rsi
        push rdx
        push rcx
        push r8
        push r9
        push r10
        push r11
        push rbx
        push rbp
        mov rbp, rsp
        mov rsi, [rax + 8]

        mov ebx, [rip + {size}]
        test ebx, ebx
        jnz 3f
        mov eax, 1
        cpuid
        mov ebx, 512
        bt ecx, 27                 // OSXSAVE
        jnc 2f
        mov eax, 0x0d
        xor ecx, ecx
        cpuid                      // EBX is the size for the current XCR0
    2:
        mov [rip + {size}], ebx
    3:
        // Probe large frames (e.g. AMX) and align both XSAVE and the call.
        mov eax, ebx
    4:
        cmp eax, 4096
        jb 5f
        sub rsp, 4096
        test byte ptr [rsp], 0
        sub eax, 4096
        jmp 4b
    5:
        sub rsp, rax
        and rsp, -64
        cmp ebx, 512
        je 6f
        // Clear all eight header words before writing standard-format state.
        lea rdi, [rsp + 512]
        xor eax, eax
        mov ecx, 8
        rep stosq
        mov eax, {mask}
        xor edx, edx
        xsave64 [rsp]
        jmp 7f
    6:
        fxsave64 [rsp]
    7:
        lea rdi, [rsi + 8]
        call [rsi]
        sub rax, fs:0

        cmp ebx, 512
        je 8f
        mov rcx, rax
        mov eax, {mask}
        xor edx, edx
        xrstor64 [rsp]
        mov rax, rcx
        jmp 9f
    8:
        fxrstor64 [rsp]
    9:
        mov rsp, rbp
        pop rbp
        pop rbx
        pop r11
        pop r10
        pop r9
        pop r8
        pop rcx
        pop rdx
        pop rsi
        pop rdi
        ret
        ",
        size = sym STATE_SIZE,
        mask = const STATE_MASK,
    )
}
