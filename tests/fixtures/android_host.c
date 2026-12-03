#include <android/dlext.h>
#include <dlfcn.h>

_Thread_local int counter = 7;

static int next_value(void) {
    return ++counter;
}

static void *resolve_increment(void) {
    return next_value;
}

int increment(void) __attribute__((ifunc("resolve_increment")));

void *open_another_copy(const char *path) {
    android_dlextinfo options = { .flags = ANDROID_DLEXT_FORCE_LOAD };
    return android_dlopen_ext(path, RTLD_NOW, &options);
}
