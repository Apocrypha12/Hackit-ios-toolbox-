#include "activation/error_codes.h"
#include <string.h>
#include <stddef.h>

struct mapping { const char *key; const char *msg; enum act_cause cause; };

static const struct mapping g_map[] = {
    { "DEVICE_INFO_XML_MISSING", "ALEndPointError", ACT_CAUSE_BYTE_FIDELITY },
    { "INVALID_ACTIVATION_INFO",  NULL,              ACT_CAUSE_BYTE_FIDELITY },
    { "Invalid input",            NULL,              ACT_CAUSE_DRM_LOCKED     },
    { "Invalid activation nonce", NULL,              ACT_CAUSE_NONCE_MISMATCH },
    { "Received unknown command", NULL,              ACT_CAUSE_CMD_REMOVED    },
    { "not eligible",             NULL,              ACT_CAUSE_DEVICE_INELIGIBLE },
};

enum act_cause act_classify(const char *error_key, const char *message_key, int code)
{
    for (size_t i = 0; i < sizeof(g_map) / sizeof(g_map[0]); i++) {
        if (g_map[i].key && error_key && !strcmp(g_map[i].key, error_key))
            return g_map[i].cause;
        if (g_map[i].msg && message_key && strstr(message_key, g_map[i].msg))
            return g_map[i].cause;
    }
    if (code == -1) return ACT_CAUSE_NONCE_MISMATCH;
    return ACT_CAUSE_UNKNOWN;
}

const char *act_cause_next_step(enum act_cause c)
{
    switch (c) {
    case ACT_CAUSE_BYTE_FIDELITY:
        return "hexdiff the re-emitted plist against the captured bytes; "
               "re-serialisation corrupts <data> blobs";
    case ACT_CAUSE_NONCE_STALE:
        return "issue a fresh session; one attempt per nonce, no retries";
    case ACT_CAUSE_NONCE_MISMATCH:
        return "set ActivationRandomness to the nonce parsed out of "
               "HandshakeRequestMessage; do not mint your own";
    case ACT_CAUSE_DRM_LOCKED:
        return "FairPlay session never established; re-run drmHandshake and "
               "verify the response parses to the same dict Apple sent";
    case ACT_CAUSE_CMD_REMOVED:
        return "command absent on this build; consult the command matrix";
    case ACT_CAUSE_DEVICE_INELIGIBLE:
        return "server-side refusal; record must be re-signed for this MEID";
    case ACT_CAUSE_UNKNOWN:
        return "capture with `idevicesyslog -m mobileactivationd` and extend "
               "the mapping table";
    case ACT_CAUSE_SERVER:
        return "Albert returned non-200; check connectivity and TLS";
    }
    return "?";
}
