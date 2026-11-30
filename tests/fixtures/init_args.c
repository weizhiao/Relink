static int result;
static int *on_unload;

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

__attribute__((destructor))
static void fini(void) {
    if (on_unload)
        *on_unload = result;
}
