#include "device/chip_db.h"
#include <string.h>

/* Board IDs are only populated where the SoC spans boards with divergent
 * ramdisk constraints. bdid 0 means "any board for this CPID". */
static const struct chip_db_entry g_db[] = {
    { 0x8942, 0, "A5",   NULL,    EXPLOIT_LIMERA1N,   SEP_NOT_PRESENT,     false, 0 },
    { 0x8945, 0, "A5X",  NULL,    EXPLOIT_LIMERA1N,   SEP_NOT_PRESENT,     false, 0 },
    { 0x8947, 0, "A5r2", NULL,    EXPLOIT_CHECKM8_32, SEP_NOT_PRESENT,     false, 0 },
    { 0x8950, 0, "A6",   NULL,    EXPLOIT_CHECKM8_32, SEP_NOT_PRESENT,     false, 0 },
    { 0x8955, 0, "A6X",  NULL,    EXPLOIT_CHECKM8_32, SEP_NOT_PRESENT,     false, 0 },
    { 0x8960, 0, "A7",   NULL,    EXPLOIT_CHECKM8_64, SEP_PRESENT_PATCHED, false, 0 },
    { 0x8965, 0, "A7",   NULL,    EXPLOIT_CHECKM8_64, SEP_PRESENT_PATCHED, false, 0 },
    { 0x7000, 0, "A8",   NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x7001, 0, "A8X",  NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8000, 0, "A9",   NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8001, 0, "A9X",  NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8003, 0, "A9",   NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8010, 0, "A10",  NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8011, 0, "A10X", NULL,    EXPLOIT_CHECKM8_64, SEP_REPLAY_ONLY,     true,  0 },
    { 0x8015, 0, "A11",  NULL,    EXPLOIT_CHECKM8_64, SEP_PRESENT_PATCHED, true,  0 },
    /* A12 and up: no bootrom path. Present for classification and probing only. */
    { 0x8020, 0, "A12",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8021, 0, "A12X", NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8027, 0, "A12Z", NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8030, 0, "A13",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8101, 0, "A14",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8110, 0, "A15",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8120, 0, "A16",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
    { 0x8130, 0, "A17",  NULL,    EXPLOIT_NONE,       SEP_PRESENT_PATCHED, true,  0 },
};

static const size_t g_db_len = sizeof(g_db) / sizeof(g_db[0]);

const struct chip_db_entry *chip_db_lookup(uint32_t cpid, uint32_t bdid)
{
    const struct chip_db_entry *wild = NULL;
    for (size_t i = 0; i < g_db_len; i++) {
        if (g_db[i].cpid != cpid) continue;
        if (bdid && g_db[i].bdid == bdid) return &g_db[i];
        if (!g_db[i].bdid && !wild) wild = &g_db[i];
    }
    return wild;
}

const struct chip_db_entry *chip_db_lookup_by_model(const char *hw_model)
{
    if (!hw_model) return NULL;
    for (size_t i = 0; i < g_db_len; i++)
        if (g_db[i].hw_model && !strcmp(g_db[i].hw_model, hw_model))
            return &g_db[i];
    return NULL;
}

size_t chip_db_count(void) { return g_db_len; }
const struct chip_db_entry *chip_db_at(size_t idx) { return idx < g_db_len ? &g_db[idx] : NULL; }

const char *exploit_class_name(enum exploit_class c)
{
    switch (c) {
    case EXPLOIT_LIMERA1N:   return "limera1n";
    case EXPLOIT_CHECKM8_32: return "checkm8-32";
    case EXPLOIT_CHECKM8_64: return "checkm8-64";
    case EXPLOIT_NONE:       return "none";
    }
    return "?";
}

const char *sep_state_name(enum sep_state s)
{
    switch (s) {
    case SEP_NOT_PRESENT:     return "absent";
    case SEP_PRESENT_PATCHED: return "present/patched";
    case SEP_REPLAY_ONLY:     return "replay-only";
    case SEP_UNKNOWN:         return "unknown";
    }
    return "?";
}
