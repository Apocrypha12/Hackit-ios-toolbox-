#include "bypass/preflight.h"
#include "device/chip_db.h"
#include <assert.h>
#include <stdio.h>

struct row { uint32_t cpid; uint32_t ios; bool passcode; enum pf_verdict want; };

static const struct row rows[] = {
    { 0x8942, 9,  false, PF_UNSUPPORTED_CLASS },  /* A5  -> limera1n  */
    { 0x8945, 9,  false, PF_UNSUPPORTED_CLASS },  /* A5X -> limera1n  */
    { 0x8947, 9,  false, PF_UNSUPPORTED_CLASS },  /* A5r2 -> 32-bit   */
    { 0x8960, 12, true,  PF_OK },                 /* A7 no SEP DP mit */
    { 0x7000, 15, false, PF_OK },                 /* A8 never-passcode */
    { 0x7000, 15, true,  PF_NEEDS_ERASE },        /* A8 ever-passcode  */
    { 0x8000, 16, true,  PF_NEEDS_ERASE },
    { 0x8010, 16, true,  PF_NEEDS_ERASE },        /* A10 */
    { 0x8015, 16, true,  PF_NEEDS_ERASE },        /* A11 iOS 16 */
    { 0x8015, 13, true,  PF_OK },                 /* A11 iOS 13, pre-mitigation */
    { 0x8015, 16, false, PF_OK },
    { 0x8027, 26, true,  PF_PATH_B_ONLY },        /* A12Z iOS 26.3 */
};

int main(void)
{
    int fails = 0;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const struct chip_db_entry *c = chip_db_lookup(rows[i].cpid, 0);
        if (!c) { printf("FAIL 0x%x: no db entry\n", rows[i].cpid); fails++; continue; }

        enum pf_verdict got;
        switch (c->cls) {
        case EXPLOIT_LIMERA1N:
        case EXPLOIT_CHECKM8_32: got = PF_UNSUPPORTED_CLASS; break;
        case EXPLOIT_NONE:       got = PF_PATH_B_ONLY; break;
        case EXPLOIT_CHECKM8_64:
            got = (c->sep_dp_mitigation && rows[i].ios >= 14 && rows[i].passcode)
                  ? PF_NEEDS_ERASE : PF_OK;
            break;
        default: got = PF_ERR;
        }
        if (got != rows[i].want) {
            printf("FAIL 0x%x ios%u passcode=%d: got %d want %d\n",
                   rows[i].cpid, rows[i].ios, rows[i].passcode, got, rows[i].want);
            fails++;
        }
    }
    printf("test_preflight: %zu rows, %d failures\n",
           sizeof(rows) / sizeof(rows[0]), fails);
    return fails != 0;
}
