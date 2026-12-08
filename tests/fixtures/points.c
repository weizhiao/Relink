static volatile int base_points;

__attribute__((constructor)) static void init_points(void) {
    base_points = 40;
}

int points(void) {
    return base_points;
}
