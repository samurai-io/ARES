/* Toy data for an offline symbol inventory. */
static unsigned clamp_percent(unsigned n) {
    return n > 100 ? 100 : n;
}

unsigned display_percent(unsigned value) {
    return clamp_percent(value);
}

unsigned count_labels(unsigned blue, unsigned gold) {
    return blue + gold;
}
