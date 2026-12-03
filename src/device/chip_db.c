#include "device/chip_db.h"
#include "device/chip_db_table.h"
#include <string.h>

static const size_t g_db_len = sizeof(g_chip_table) / sizeof(g_chip_table[0]) - 1;

const struct chip_db_entry *chip_db_lookup(uint32_t cpid, uint32_t bdid)
{
    const struct chip_db_entry *wild = NULL;
    for (size_t i = 0; i < g_db_len; i++) {
        if (g_chip_table[i].cpid != cpid) continue;
        if (bdid && g_chip_table[i].bdid == bdid) return &g_chip_table[i];
        if (!g_chip_table[i].bdid && !wild) wild = &g_chip_table[i];
    }
    return wild;
}

const struct chip_db_entry *chip_db_lookup_by_model(const char *hw_model)
{
    if (!hw_model) return NULL;
    for (size_t i = 0; i < g_db_len; i++)
        if (g_chip_table[i].hw_model && !strcmp(g_chip_table[i].hw_model, hw_model))
            return &g_chip_table[i];
    return NULL;
}

size_t chip_db_count(void) { return g_db_len; }

const struct chip_db_entry *chip_db_at(size_t idx)
{ return idx < g_db_len ? &g_chip_table[idx] : NULL; }

int chip_db_has_platform(const struct chip_db_entry *c)
{ return c && c->cls == EXPLOIT_CHECKM8_64 && c->c8[0] != 0; }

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
