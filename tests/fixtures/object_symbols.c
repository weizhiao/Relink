__asm__(".globl answer\n.set answer, 42");

int original_slot __attribute__((section(".got"))) = 1234;

int read_slot(void) {
    return original_slot;
}
