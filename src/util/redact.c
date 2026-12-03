#include "util/redact.h"

#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING 8
#define MAXL 4096

static regex_t g_re;
static int g_ready;
static char g_ring[RING][MAXL];
static int g_slot;

static const char *k_pattern =
    "(AccountToken|FairPlayKeyData|UniqueDeviceCertificate|"
    "AccountTokenSignature|DeviceCertificateSignature)\"?[[:space:]]*[=:][[:space:]]*\"?([A-Za-z0-9+/=]{16,})";

int redact_init(void)
{
    if (g_ready) return 0;
    if (regcomp(&g_re, k_pattern, REG_EXTENDED) != 0) return -1;
    g_ready = 1;
    return 0;
}

const char *redact(const char *in)
{
    if (!in) return "";
    if (!g_ready && redact_init() != 0) return in;

    char *out = g_ring[g_slot];
    g_slot = (g_slot + 1) % RING;

    regmatch_t m[3];
    if (regexec(&g_re, in, 3, m, 0) != 0) {
        snprintf(out, MAXL, "%s", in);
        return out;
    }
    size_t pre = (size_t)m[0].rm_so;
    size_t val_start = (size_t)m[2].rm_so;
    size_t val_end = (size_t)m[2].rm_eo;

    snprintf(out, MAXL, "%.*s%.6s…(%zuB)", (int)pre, in,
             in + val_start, val_end - val_start);
    return out;
}

void redact_plist(plist_t d)
{
    static const char *keys[] = {
        "AccountToken", "FairPlayKeyData", "UniqueDeviceCertificate",
        "AccountTokenSignature", "DeviceCertificateSignature",
    };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        plist_t v = plist_dict_get_item(d, keys[i]);
        if (!v) continue;
        uint64_t n = 0;
        char *data = NULL;
        plist_get_data_val(v, &data, &n);
        free(data);
        char brief[64];
        snprintf(brief, sizeof(brief), "<%llu bytes>", (unsigned long long)n);
        plist_dict_set_item(d, keys[i], plist_new_string(brief));
    }
}
