#ifndef PREFLIGHT_H
#define PREFLIGHT_H

#include "device/chip_db.h"

enum pf_verdict {
    PF_OK                =  0,
    PF_NEEDS_ERASE       =  1,   /* recoverable: erase, then proceed */
    PF_UNSUPPORTED_CLASS =  2,   /* limera1n/32-bit: different payload */
    PF_PATH_B_ONLY       =  3,   /* no bootrom path at all */
    PF_SEP_UNSIGNABLE    =  4,
    PF_ERR               = -1,
};

struct pf_result {
    enum pf_verdict verdict;
    const struct chip_db_entry *chip;
    uint32_t cpid;
    uint32_t bdid;
    uint32_t ios_major;
    bool passcode_ever_set;
    char reason[192];
};

/* Must run while the device is still reachable over lockdown, i.e. BEFORE DFU
 * entry. Once in DFU you can no longer ask the device anything. */
int pf_evaluate(struct pf_result *out, const char *udid);
void pf_print(const struct pf_result *r);

#endif
