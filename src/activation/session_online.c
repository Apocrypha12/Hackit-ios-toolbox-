#include "activation/nonce.h"
#include "activation/error_codes.h"
#include "util/config.h"
#include "util/log.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALBERT_HANDSHAKE "https://albert.apple.com/deviceservices/drmHandshake"
#define ALBERT_ACTIVATE  "https://albert.apple.com/deviceservices/deviceActivation?device=iPhone"

struct buf { uint8_t *p; size_t n; };

static size_t on_data(void *d, size_t sz, size_t nm, void *ud)
{
    struct buf *b = ud;
    size_t add = sz * nm;
    uint8_t *np = realloc(b->p, b->n + add);
    if (!np) return 0;
    b->p = np;
    memcpy(b->p + b->n, d, add);
    b->n += add;
    return add;
}

static int post_req(const char *url, const uint8_t *body, size_t blen,
                    const char *ctype, const char *ca, struct buf *out)
{
    CURL *c = curl_easy_init();
    if (!c) return -1;
    struct curl_slist *h = curl_slist_append(NULL, ctype);
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_POST, 1L);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)blen);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, h);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, on_data);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "iOS Device Activator (MobileActivation)");
    if (ca) curl_easy_setopt(c, CURLOPT_CAINFO, ca);
    CURLcode r = curl_easy_perform(c);
    long status = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(h);
    curl_easy_cleanup(c);
    if (r != CURLE_OK) { log_error("curl: %s", curl_easy_strerror(r)); return -1; }
    if (status != 200) { log_error("albert returned HTTP %ld", status); return -1; }
    return 0;
}

static void dump_capture(const char *tag, const uint8_t *p, size_t n)
{
    const char *dir = getenv("TR4MPASS_CAPTURE_DIR");
    if (!dir) dir = config_get("capture.dir", NULL);
    if (!dir) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.bin", dir, tag);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fwrite(p, 1, n, f);
    fclose(f);
    log_info("captured %s (%zu bytes) -> %s", tag, n, path);
}

int act_session_open(mobileactivation_client_t c, struct act_session *s)
{
    (void)c;
    memset(s, 0, sizeof(*s));
    /* session info retrieval hook */
    if (!s->session_info) {
        log_warn("session info empty: %s",
                 act_cause_next_step(ACT_CAUSE_DRM_LOCKED));
        return -1;
    }

    plist_t req = plist_dict_get_item(s->session_info, "HandshakeRequestMessage");
    if (!req) { log_error("no HandshakeRequestMessage in session info"); return -1; }
    uint64_t blen = 0;
    const char *bdata = NULL;
    plist_get_data_val(req, (char **)&bdata, &blen);
    if (!bdata || blen < 16) { log_error("handshake request too short"); return -1; }

    s->nonce_len = blen;
    s->nonce = malloc(blen);
    if (!s->nonce) return -1;
    memcpy(s->nonce, bdata, blen);
    log_info("session nonce: %zu bytes", s->nonce_len);
    return 0;
}

int act_session_handshake(struct act_session *s, const char *ca)
{
    char *raw = NULL;
    uint32_t rawlen = 0;
    plist_to_bin(s->session_info, &raw, &rawlen);

    struct buf out = {0};
    if (post_req(ALBERT_HANDSHAKE, (uint8_t *)raw, rawlen,
                 "Content-Type: application/xml", ca, &out) != 0) {
        free(raw);
        return -1;
    }
    free(raw);

    dump_capture("handshake_response", out.p, out.n);
    s->handshake_raw = out.p;
    s->handshake_len = out.n;

    plist_t parsed = NULL;
    if (plist_from_memory((char *)out.p, (uint32_t)out.n, &parsed, NULL) != PLIST_ERR_SUCCESS) {
        log_error("%s", act_cause_next_step(ACT_CAUSE_BYTE_FIDELITY));
        return -1;
    }
    plist_free(parsed);
    return 0;
}

int act_build_activation_info(struct act_session *s, plist_t *out)
{
    plist_t hs = NULL;
    if (plist_from_memory((char *)s->handshake_raw, (uint32_t)s->handshake_len, &hs, NULL)
        != PLIST_ERR_SUCCESS)
        return -1;

    plist_t info = plist_new_dict();
    plist_free(hs);

    plist_dict_set_item(info, "ActivationRandomness",
        plist_new_data((const char *)s->nonce, (uint32_t)s->nonce_len));

    *out = info;
    return 0;
}

void act_session_close(struct act_session *s)
{
    if (s->session_info) plist_free(s->session_info);
    free(s->nonce);
    free(s->handshake_raw);
    memset(s, 0, sizeof(*s));
}
