#include "trust/trustcache.h"
#include "util/log.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TC_MAGIC_V1 0x00000001u

int tc_add_from_file(struct tc_entry **entries, size_t *n, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { log_error("cannot open %s", path); return -1; }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    uint8_t buf[65536];
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) EVP_DigestUpdate(c, buf, got);
    fclose(f);
    uint8_t md[32];
    unsigned int mlen = 0;
    EVP_DigestFinal_ex(c, md, &mlen);
    EVP_MD_CTX_free(c);

    struct tc_entry *e = realloc(*entries, (*n + 1) * sizeof(**entries));
    if (!e) return -1;
    *entries = e;
    memcpy(e[*n].cdhash, md, 20);
    e[*n].hash_type = 2;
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
    FILE *f = fopen(out_path, "wb");
    if (!f) return -1;

    uint32_t version = (uint32_t)v;
    fwrite(&version, 4, 1, f);
    if (v == TC_V2) {
        static const uint8_t zero[16] = {0};
        fwrite(uuid ? uuid : zero, 16, 1, f);
    }
    uint32_t count = (uint32_t)n;
    fwrite(&count, 4, 1, f);

    for (size_t i = 0; i < n; i++) {
        fwrite(entries[i].cdhash, 20, 1, f);
        fputc(entries[i].hash_type, f);
        fputc(entries[i].flags, f);
    }
    fclose(f);
    log_info("tc: wrote %zu entries (v%u) to %s", n, version, out_path);
    return 0;
}

int tc_wrap(const char *raw, const char *out_path)
{
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "img4 -i '%s' -o '%s' 2>/dev/null || "
             "img4tool -c '%s' -t trustcache -p '%s' 2>/dev/null || "
             "cp '%s' '%s'",
             raw, out_path, out_path, raw, raw, out_path);
    return system(cmd) == 0 ? 0 : -1;
}
