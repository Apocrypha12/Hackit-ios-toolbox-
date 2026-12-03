#include "device/chip_db.h"
#include <stdio.h>
#include <string.h>

struct expected_row {
    uint32_t cpid;
    enum exploit_class cls;
    const char *soc_substr;
};

static const struct expected_row g_expected[] = {
    { 0x8947, EXPLOIT_CHECKM8_32, "A5" },
    { 0x8950, EXPLOIT_CHECKM8_32, "A6" },
    { 0x8955, EXPLOIT_CHECKM8_32, "A6X" },
    { 0x8960, EXPLOIT_CHECKM8_64, "A7" },
    { 0x7000, EXPLOIT_CHECKM8_64, "A8" },
    { 0x7001, EXPLOIT_CHECKM8_64, "A8X" },
    { 0x8000, EXPLOIT_CHECKM8_64, "A9" },
    { 0x8003, EXPLOIT_CHECKM8_64, "A9" },
    { 0x8001, EXPLOIT_CHECKM8_64, "A9X" },
    { 0x8010, EXPLOIT_CHECKM8_64, "A10" },
    { 0x8011, EXPLOIT_CHECKM8_64, "A10X" },
    { 0x8015, EXPLOIT_CHECKM8_64, "A11" },
    { 0x8020, EXPLOIT_NONE,        "A12" },
    { 0x8101, EXPLOIT_NONE,        "A14" },
};

int main(void)
{
    size_t failed = 0;
    const size_t n = sizeof(g_expected) / sizeof(g_expected[0]);
    for (size_t i = 0; i < n; i++) {
        const struct expected_row *exp = &g_expected[i];
        const struct chip_db_entry *entry = chip_db_lookup(exp->cpid, 0);
        if (!entry) {
            fprintf(stderr, "[chip-db-canary] FAIL: CPID 0x%04X missing\n", exp->cpid);
            failed++;
            continue;
        }
        if (entry->cls != exp->cls) {
            fprintf(stderr, "[chip-db-canary] FAIL: CPID 0x%04X class=%d expected %d\n",
                    exp->cpid, (int)entry->cls, (int)exp->cls);
            failed++;
        }
        if (strstr(entry->soc, exp->soc_substr) == NULL) {
            fprintf(stderr, "[chip-db-canary] FAIL: CPID 0x%04X soc=\"%s\" missing \"%s\"\n",
                    exp->cpid, entry->soc, exp->soc_substr);
            failed++;
        }
    }
    if (failed != 0) {
        fprintf(stderr, "[chip-db-canary] FAIL: %zu divergence(s)\n", failed);
        return 1;
    }
    fprintf(stderr, "[chip-db-canary] OK: %zu rows verified\n", n);
    return 0;
}
