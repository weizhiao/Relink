static int result;
static int *on_unload = &result;

void init(int argc, char **argv, char **envp) {
    result = argc == 1 && argv[1] == 0 && argv[0][0] == 'a';
}

__attribute__((constructor))
static void init_array(int argc, char **argv, char **envp) {
    if (argc == 1 && argv[0][0] == 'a' && envp[0][0] == 'K' && envp[1] == 0)
        result += 2;
}

int observe(int *out) {
    on_unload = out;
    return result;
}

__attribute__((destructor(101)))
static void fini_first(void) {
    *on_unload = *on_unload * 10 + 1;
}

__attribute__((destructor(102)))
static void fini_second(void) {
    *on_unload = *on_unload * 10 + 2;
}

void fini(void) {
    *on_unload = *on_unload * 10 + 3;
}
