#include "trust/trustcache.h"
#include "util/log.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CSMAGIC values from xnu bsd/kern/trust_cache.h. The magic doubles as the
 * format version, so there is no separate version word. */
#define CSMAGIC_TRUSTCACHE     0xE3B0C442u
#define CSMAGIC_TRUSTCACHE_V2  0xE3B0C443u
#define TC_HASH_TYPE_SHA256    2u
#define TC_ENTRY_LEN           22u   /* 20 cdhash + hash_type + flags */

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int tc_add_from_file(struct tc_entry **entries, size_t *n, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { log_error("cannot open %s", path); return -1; }

    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) { fclose(f); return -1; }
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    uint8_t buf[65536];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) EVP_DigestUpdate(c, buf, got);
    fclose(f);

    uint8_t md[32];
    unsigned int mlen = 0;
    EVP_DigestFinal_ex(c, md, &mlen);
    EVP_MD_CTX_free(c);
    if (mlen != 32) return -1;

    struct tc_entry *e = realloc(*entries, (*n + 1) * sizeof(**entries));
    if (!e) return -1;
    *entries = e;
    memcpy(e[*n].cdhash, md, sizeof(e[*n].cdhash));
    e[*n].hash_type = TC_HASH_TYPE_SHA256;
    e[*n].flags = 0;
    (*n)++;

    char h[41];
    for (int i = 0; i < 20; i++) sprintf(h + i * 2, "%02x", md[i]);
    h[40] = 0;
    log_info("tc: +%.40s (%s)", h, path);
    return 0;
}

int tc_build(struct tc_entry *entries, size_t n, enum tc_version v,
             const uint8_t uuid[16], const char *out_path)
{
    if (!entries || n == 0) { log_error("tc: no entries"); return -1; }
    if (v != TC_V1 && v != TC_V2) { log_error("tc: bad version %d", (int)v); return -1; }
    if (n > 0xFFFFu) { log_error("tc: %zu entries exceeds header capacity", n); return -1; }

    uint8_t hdr[24];
    size_t hlen = 0;
    put_le32(hdr + hlen, v == TC_V2 ? CSMAGIC_TRUSTCACHE_V2 : CSMAGIC_TRUSTCACHE);
    hlen += 4;
    if (v == TC_V2) {
        if (uuid) memcpy(hdr + hlen, uuid, 16);
        else      memset(hdr + hlen, 0, 16);
        hlen += 16;
    }
    put_le32(hdr + hlen, (uint32_t)n);
    hlen += 4;

    FILE *f = fopen(out_path, "wb");
    if (!f) { log_error("tc: cannot open %s", out_path); return -1; }

    int rc = -1;
    if (fwrite(hdr, 1, hlen, f) != hlen) goto done;
    for (size_t i = 0; i < n; i++) {
        uint8_t ent[TC_ENTRY_LEN];
        memcpy(ent, entries[i].cdhash, 20);
        ent[20] = entries[i].hash_type;
        ent[21] = entries[i].flags;
        if (fwrite(ent, 1, sizeof ent, f) != sizeof ent) goto done;
    }
    if (fflush(f) != 0) goto done;
    rc = 0;
done:
    if (fclose(f) != 0) rc = -1;
    if (rc == 0)
        log_info("tc: wrote %zu entries (v%u, %zu B) to %s",
                 n, (unsigned)v, hlen + n * TC_ENTRY_LEN, out_path);
    return rc;
}

int tc_wrap(const char *raw, const char *out_path)
{
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "img4 -i '%s' -o '%s' 2>/dev/null || "
             "img4tool -c '%s' -t trustcache -p '%s' 2>/dev/null",
             raw, out_path, out_path, raw);
    if (system(cmd) != 0) {
        log_warn("tc: no img4 tool; %s is an unwrapped trust cache", out_path);
        return -1;
    }
    return 0;
}
