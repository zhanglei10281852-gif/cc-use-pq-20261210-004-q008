/*
 * Benign synthetic switch image for offline version-attribution review.
 * Two approved revisions are compiled from this same source with -DFW_REV=1/2.
 * The code layout is intentionally stable: thermal_guard keeps the same ELF
 * address and size in both revisions while the build-id and file digest differ,
 * modelling same-named functions at the same runtime address across a switch.
 * This program is only compiled as a qualified image; the switch trace itself
 * is synthesized by fixtures/switch.js and never drives this binary.
 */
#ifndef FW_REV
#define FW_REV 1
#endif
#define XSTR(x) STR(x)
#define STR(x) #x

/* Rev 1 threshold 75; rev 2 threshold 80. Both immediates share encoding width. */
#define THERMAL_LIMIT (70 + 5 * FW_REV)

__attribute__((noinline)) static int thermal_guard(int sensor) {
    return sensor >= THERMAL_LIMIT;
}

__attribute__((noinline, used)) static int insulation_guard(int sensor) {
    return sensor < 50;
}

__attribute__((used)) static const char firmware_revision[] =
    "switch-controller-v" XSTR(FW_REV);

int main(void) {
    return thermal_guard(76) ? 0 : 1;
}
