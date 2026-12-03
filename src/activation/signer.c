#include "activation/signer.h"
#include "util/log.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdlib.h>
#include <string.h>

static EVP_PKEY *g_key;
static char g_origin[32] = "none";

int signer_load(const char *pem_path)
{
    if (g_key) return 0;
    if (!pem_path) { log_warn("TR4MPASS_SIGNING_KEY unset"); return -1; }

    FILE *f = fopen(pem_path, "r");
    if (!f) { log_error("cannot open signing key %s", pem_path); return -1; }
    g_key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    if (!g_key) { log_error("%s is not a PEM private key", pem_path); return -1; }

    snprintf(g_origin, sizeof(g_origin), "self-signed");
    log_warn("signing with a local key — only a patched mobileactivationd "
             "will accept this record");
    return 0;
}

int signer_available(void) { return g_key != NULL; }
const char *signer_origin(void) { return g_origin; }

static int sign_data(const uint8_t *data, size_t n, plist_t *sig_out)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t slen = 0;
    int rc = -1;

    if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, g_key) == 1
        && EVP_DigestSign(ctx, NULL, &slen, data, n) == 1) {
        uint8_t *sig = malloc(slen);
        if (sig && EVP_DigestSign(ctx, sig, &slen, data, n) == 1) {
            *sig_out = plist_new_data((const char *)sig, (uint32_t)slen);
            rc = 0;
        }
        free(sig);
    }
    EVP_MD_CTX_free(ctx);
    return rc;
}

int signer_sign(plist_t record)
{
    if (!g_key) return -1;

    static const char *pairs[][2] = {
        { "AccountToken", "AccountTokenSignature" },
        { "DeviceCertificate", "DeviceCertificateSignature" },
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        plist_t val = plist_dict_get_item(record, pairs[i][0]);
        if (!val) { log_warn("nothing to sign for %s", pairs[i][0]); continue; }

        uint64_t n = 0;
        char *data = NULL;
        plist_get_data_val(val, &data, &n);
        if (!data || !n) { free(data); log_warn("%s empty — signature is meaningless", pairs[i][0]); continue; }

        plist_t sig = NULL;
        if (sign_data((uint8_t *)data, (size_t)n, &sig) == 0) {
            plist_dict_set_item(record, pairs[i][1], sig);
            log_info("signed %s (%llu bytes)", pairs[i][0], (unsigned long long)n);
        }
        free(data);
    }
    return 0;
}

int signer_ecdsa_sign(const char *pem_path, const unsigned char *data, size_t len,
                      unsigned char **sig_out, size_t *sig_len)
{
    if (!data || !sig_out || !sig_len) return -1;
    if (signer_load(pem_path) != 0) return -1;

    plist_t sig_plist = NULL;
    if (sign_data(data, len, &sig_plist) != 0 || !sig_plist) return -1;

    uint64_t n = 0;
    char *raw = NULL;
    plist_get_data_val(sig_plist, &raw, &n);
    plist_free(sig_plist);
    if (!raw || n == 0) { free(raw); return -1; }

    *sig_out = (unsigned char *)raw;
    *sig_len = (size_t)n;
    return 0;
}
