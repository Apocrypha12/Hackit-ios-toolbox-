#include "trust/nonce.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex2bin(const char *hex, uint8_t *out, size_t *len)
{
    size_t hl = strlen(hex), n = hl / 2;
    if (n > NONCE_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    *len = n;
    return 0;
}

int nonce_read(irecv_client_t c, uint8_t *out, size_t *len)
{
    char *val = NULL;
    if (irecv_getenv(c, "apnonce", &val) != IRECV_E_SUCCESS || !val) return -1;
    int rc = hex2bin(val, out, len);
    free(val);
    return rc;
}

int nonce_pin(irecv_client_t c, const uint8_t *nonce, size_t len)
{
    char hex[NONCE_MAX * 2 + 1];
    for (size_t i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", nonce[i]);
    hex[len * 2] = 0;

    if (irecv_setenv(c, "apnonce", hex) != IRECV_E_SUCCESS) return -1;

    uint8_t check[NONCE_MAX]; size_t clen = 0;
    if (nonce_read(c, check, &clen) != 0) {
        log_error("apnonce write did not take; refusing to sign");
        return -1;
    }
    if (!nonce_equal(nonce, len, check, clen)) {
        log_error("apnonce mismatch after write");
        return -1;
    }
    log_info("apnonce pinned (%zu bytes)", len);
    return 0;
}

int nonce_generate(uint8_t *out, size_t *len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, 20, f);
    fclose(f);
    if (got != 20) return -1;
    *len = got;
    return 0;
}

int nonce_equal(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    return al == bl && memcmp(a, b, al) == 0;
}
