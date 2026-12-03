/* chip_db.h — SoC capability model.
 * Classifies SoC capabilities, exploit class requirements, and SEP data protection mitigations.
 */
#ifndef CHIP_DB_H
#define CHIP_DB_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

enum exploit_class {
    EXPLOIT_NONE = 0,
    EXPLOIT_LIMERA1N,     /* A5, A5X — bootrom, pre-checkm8 */
    EXPLOIT_CHECKM8_32,   /* A5r2, A6, A6X — Haywire variant */
    EXPLOIT_CHECKM8_64,   /* A7..A11 — 64-bit checkm8 */
};

enum sep_state {
    SEP_UNKNOWN = 0,
    SEP_NOT_PRESENT,      /* A5..A6X */
    SEP_PRESENT_PATCHED,  /* A7, A11 — blackbird inapplicable */
    SEP_REPLAY_ONLY,      /* A8, A8X, A9, A9X, A10, A10X */
};

struct chip_db_entry {
    uint32_t          cpid;
    uint32_t          bdid;          /* 0 = wildcard across boards */
    const char       *soc;
    const char       *hw_model;      /* e.g. "d22ap"; NULL if wildcard */
    enum exploit_class cls;
    enum sep_state    sep;
    /* iOS >= 14 + this SoC + ever-passcoded => data partition will not
     * decrypt under a DFU boot. SEP data-protection mitigation. */
    bool              sep_dp_mitigation;
    uint32_t          ramdisk_supported_ios_min;
};

const struct chip_db_entry *chip_db_lookup(uint32_t cpid, uint32_t bdid);
const struct chip_db_entry *chip_db_lookup_by_model(const char *hw_model);
size_t chip_db_count(void);
const struct chip_db_entry *chip_db_at(size_t idx);
const char *exploit_class_name(enum exploit_class c);
const char *sep_state_name(enum sep_state s);

#endif /* CHIP_DB_H */
