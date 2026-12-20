extern int missing;
int discarded __attribute__((section(".discard"))) = 1;
int *unused __attribute__((section(".discard"))) = &missing;
int temporary __attribute__((section(".temporary"))) = 42;

static int result;

__attribute__((constructor)) static void initialize(void) {
    result += temporary;
}

int value(void) {
#if KEEP
    return result + discarded;
#else
    return result;
#endif
}
