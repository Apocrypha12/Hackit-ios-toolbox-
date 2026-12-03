/* tss.h — ECID-specific AP ticket signing.
 * Defines request and result structures for talking to Apple's TSS server.
 */
#ifndef TSS_H
#define TSS_H

#include <stdint.h>
#include <stddef.h>
#include <plist/plist.h>

struct tss_request {
    uint32_t cpid;
    uint32_t bdid;
    uint64_t ecid;
    uint32_t security_domain;
    const char *product_type;   /* iPhone10,3 */
    const char *build;          /* 16G77 */
    const uint8_t *apnonce;     /* must match the device's live nonce */
    size_t apnonce_len;
    const uint8_t *sepnonce;
    size_t sepnonce_len;
    plist_t manifest;           /* BuildManifest identity subtree */
    const char **components;    /* NULL-terminated: "iBSS","iBEC","SEP" */
};

struct tss_result {
    plist_t blobs;              /* component -> data, for img4 repack */
    int     status;
    char    message[256];
};

int  tss_sign(const struct tss_request *req, struct tss_result *out,
              const char *tss_url, int retries);
int  tss_write_shsh2(const struct tss_result *r, const char *path);
void tss_result_free(struct tss_result *r);

#endif
