#include "trust/tss.h"
#include "util/log.h"

#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TSS_DEFAULT "https://gs.apple.com/TSS/controller?action=2"
#define TSS_HOST_PLATFORM "macOS"
#define TSS_VERSION_INFO "libauthinstall-1073.0.2"

struct buf { uint8_t *p; size_t n; };

static size_t on_data(void *d, size_t s, size_t n, void *ud)
{
    struct buf *b = ud;
    size_t add = s * n;
    uint8_t *np = realloc(b->p, b->n + add);
    if (!np) return 0;
    b->p = np;
    memcpy(b->p + b->n, d, add);
    b->n += add;
    return add;
}

static plist_t component_dict(plist_t manifest, const char *name)
{
    plist_t entry = plist_dict_get_item(manifest, name);
    if (!entry) return NULL;
    plist_t c = plist_copy(entry);
    plist_dict_remove_item(c, "Digest");
    plist_dict_set_item(c, "Digest", plist_copy(plist_dict_get_item(entry, "Digest")));
    plist_dict_remove_item(c, "Trusted");
    plist_dict_set_item(c, "Trusted", plist_new_bool(1));
    return c;
}

static plist_t build_request(const struct tss_request *req)
{
    plist_t r = plist_new_dict();
    char tmp[64];

    plist_dict_set_item(r, "@APTicket",    plist_new_bool(1));
    plist_dict_set_item(r, "@BBTicket",    plist_new_bool(1));
    plist_dict_set_item(r, "@HostIpAddress", plist_new_string("192.168.0.1"));
    plist_dict_set_item(r, "@HostPlatformInfo", plist_new_string(TSS_HOST_PLATFORM));
    plist_dict_set_item(r, "@VersionInfo", plist_new_string(TSS_VERSION_INFO));
    plist_dict_set_item(r, "@UUID", plist_new_string("00000000-0000-0000-0000-000000000000"));

    snprintf(tmp, sizeof(tmp), "0x%02x", req->cpid);
    plist_dict_set_item(r, "ApChipID", plist_new_string(tmp));
    snprintf(tmp, sizeof(tmp), "0x%02x", req->bdid);
    plist_dict_set_item(r, "ApBoardID", plist_new_string(tmp));
    snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)req->ecid);
    plist_dict_set_item(r, "ApECID", plist_new_string(tmp));
    snprintf(tmp, sizeof(tmp), "0x%02x", req->security_domain);
    plist_dict_set_item(r, "ApSecurityDomain", plist_new_string(tmp));
    plist_dict_set_item(r, "ApProductionMode", plist_new_bool(1));
    plist_dict_set_item(r, "ApInternalMode",   plist_new_bool(0));
    plist_dict_set_item(r, "ApImg4Ticket",     plist_new_bool(1));

    plist_dict_set_item(r, "ApNonce",
        plist_new_data((const char *)req->apnonce, (uint32_t)req->apnonce_len));
    if (req->sepnonce_len)
        plist_dict_set_item(r, "SepNonce",
            plist_new_data((const char *)req->sepnonce, (uint32_t)req->sepnonce_len));

    for (const char **c = req->components; c && *c; c++) {
        plist_t d = component_dict(req->manifest, *c);
        if (!d) { log_warn("manifest has no %s entry", *c); continue; }
        plist_dict_set_item(r, *c, d);
    }
    return r;
}

int tss_sign(const struct tss_request *req, struct tss_result *out,
             const char *tss_url, int retries)
{
    memset(out, 0, sizeof(*out));
    if (!req->apnonce_len) {
        snprintf(out->message, sizeof(out->message), "no ApNonce: ticket would be unbound");
        return -1;
    }
    for (const char **c = req->components; c && *c; c++) {
        if (!strcmp(*c, "SEP") && !req->sepnonce_len) {
            snprintf(out->message, sizeof(out->message),
                     "SEP requested without SepNonce: A10+ will reject the ticket");
            return -1;
        }
    }

    plist_t rq = build_request(req);
    char *body = NULL; uint32_t body_len = 0;
    plist_to_xml(rq, &body, &body_len);
    plist_free(rq);

    int rc = -1;
    for (int attempt = 0; attempt <= retries && rc != 0; attempt++) {
        if (attempt) { log_warn("tss retry %d", attempt); sleep(1 << attempt); }

        struct buf resp = {0};
        CURL *c = curl_easy_init();
        if (!c) break;
        struct curl_slist *h = curl_slist_append(NULL, "Content-Type: text/xml; charset=\"utf-8\"");
        curl_easy_setopt(c, CURLOPT_URL, tss_url ? tss_url : TSS_DEFAULT);
        curl_easy_setopt(c, CURLOPT_POST, 1L);
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)body_len);
        curl_easy_setopt(c, CURLOPT_HTTPHEADER, h);
        curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, on_data);
        curl_easy_setopt(c, CURLOPT_WRITEDATA, &resp);
        curl_easy_setopt(c, CURLOPT_TIMEOUT, 45L);
        CURLcode cr = curl_easy_perform(c);
        curl_slist_free_all(h);
        curl_easy_cleanup(c);
        if (cr != CURLE_OK) { free(resp.p); continue; }

        plist_t parsed = NULL;
        if (plist_from_memory((char *)resp.p, (uint32_t)resp.n, &parsed, NULL) != PLIST_ERR_SUCCESS) {
            free(resp.p);
            continue;
        }
        free(resp.p);

        plist_t st = plist_dict_get_item(parsed, "STATUS");
        uint64_t status = 0;
        if (st) plist_get_uint_val(st, &status);
        out->status = (int)status;

        if (status == 0) {
            plist_t blobs = plist_new_dict();
            for (const char **cn = req->components; cn && *cn; cn++) {
                plist_t entry = plist_dict_get_item(parsed, *cn);
                plist_t blob = entry ? plist_dict_get_item(entry, "Blob") : NULL;
                if (blob) plist_dict_set_item(blobs, *cn, plist_copy(blob));
            }
            out->blobs = blobs;
            rc = 0;
        } else {
            plist_t msg = plist_dict_get_item(parsed, "MESSAGE");
            char *m = NULL;
            if (msg) plist_get_string_val(msg, &m);
            snprintf(out->message, sizeof(out->message), "STATUS %d: %s",
                     (int)status, m ? m : "no message");
            free(m);
        }
        plist_free(parsed);
    }

    free(body);
    if (rc != 0) log_error("tss: %s", out->message);
    return rc;
}

int tss_write_shsh2(const struct tss_result *r, const char *path)
{
    char *xml = NULL; uint32_t n = 0;
    plist_to_xml(r->blobs, &xml, &n);
    FILE *f = fopen(path, "w");
    if (!f) { free(xml); return -1; }
    fwrite(xml, 1, n, f);
    fclose(f);
    free(xml);
    return 0;
}

void tss_result_free(struct tss_result *r)
{
    if (r->blobs) plist_free(r->blobs);
    memset(r, 0, sizeof(*r));
}
