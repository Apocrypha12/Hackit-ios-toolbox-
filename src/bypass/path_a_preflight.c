#include "bypass/preflight.h"
#include "device/device.h"
#include "util/log.h"

#include <string.h>
#include <stdio.h>

/* Lockdown query: has a passcode ever been set since the last restore?
 * `PasscodeSet` is live state; `AKS` identity survives passcode removal, which
 * is what actually matters — "currently off" is not enough on A10/A11 iOS 16+. */
static int passcode_ever_set(const char *udid, bool *out)
{
    char val[32] = {0};
    *out = false;
    if (device_lockdown_get(udid, "com.apple.mobile.iTunes", "PasscodeSet", val, sizeof(val)) == 0
        && (!strcmp(val, "true") || !strcmp(val, "1")))
        *out = true;

    char aks[32] = {0};
    if (device_lockdown_get(udid, "com.apple.mobile.iTunes", "AKSIdentity", aks, sizeof(aks)) == 0
        && aks[0] && strcmp(aks, "0"))
        *out = true;
    return 0;
}

int pf_evaluate(struct pf_result *out, const char *udid)
{
    memset(out, 0, sizeof(*out));
    out->verdict = PF_ERR;

    struct device_info di;
    if (device_info_get(udid, &di) != 0) {
        snprintf(out->reason, sizeof(out->reason), "device unreachable over lockdown");
        return -1;
    }
    out->ios_major = di.ios_major;

    const struct chip_db_entry *chip = chip_db_lookup(di.cpid, di.bdid);
    if (!chip) {
        snprintf(out->reason, sizeof(out->reason), "unknown CPID 0x%x", di.cpid);
        return -1;
    }
    out->chip = chip;
    out->cpid = di.cpid;
    out->bdid = di.bdid;

    switch (chip->cls) {
    case EXPLOIT_LIMERA1N:
        out->verdict = PF_UNSUPPORTED_CLASS;
        snprintf(out->reason, sizeof(out->reason),
                 "%s needs limera1n, not checkm8", chip->soc);
        return 0;
    case EXPLOIT_CHECKM8_32:
        out->verdict = PF_UNSUPPORTED_CLASS;
        snprintf(out->reason, sizeof(out->reason),
                 "%s needs the 32-bit Haywire payload", chip->soc);
        return 0;
    case EXPLOIT_NONE:
        out->verdict = PF_PATH_B_ONLY;
        snprintf(out->reason, sizeof(out->reason),
                 "%s has no bootrom path", chip->soc);
        return 0;
    case EXPLOIT_CHECKM8_64:
        break;
    }

    passcode_ever_set(udid, &out->passcode_ever_set);

    if (chip->sep_dp_mitigation && out->ios_major >= 14 && out->passcode_ever_set) {
        out->verdict = PF_NEEDS_ERASE;
        snprintf(out->reason, sizeof(out->reason),
                 "%s iOS %u with prior passcode: SEP panics on data decrypt under a "
                 "DFU boot. Erase first or the patch has no target.", chip->soc, out->ios_major);
        return 0;
    }

    out->verdict = PF_OK;
    snprintf(out->reason, sizeof(out->reason), "%s iOS %u, SEP %s, passcode %s",
             chip->soc, out->ios_major, sep_state_name(chip->sep),
             out->passcode_ever_set ? "ever-set" : "never-set");
    return 0;
}

void pf_print(const struct pf_result *r)
{
    const char *tag = "UNKNOWN";
    switch (r->verdict) {
    case PF_OK: tag = "OK"; break;
    case PF_NEEDS_ERASE: tag = "ERASE-FIRST"; break;
    case PF_UNSUPPORTED_CLASS: tag = "OTHER-PAYLOAD"; break;
    case PF_PATH_B_ONLY: tag = "PATH-B"; break;
    case PF_SEP_UNSIGNABLE: tag = "SEP"; break;
    case PF_ERR: default: tag = "ERROR"; break;
    }
    log_info("preflight: %s — %s", tag, r->reason);
}
