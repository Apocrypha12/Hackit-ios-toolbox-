#include "bypass/path_b_identity.h"
#include "activation/nonce.h"
#include "activation/record.h"
#include "activation/signer.h"
#include "util/exitcodes.h"
#include "util/fs.h"
#include "util/log.h"

#include <curl/curl.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobileactivation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALBERT_ACTIVATE "https://albert.apple.com/deviceservices/deviceActivation?device=iPhone"

struct buf { uint8_t *p; size_t n; };

size_t act_write_cb(void *d, size_t sz, size_t nm, void *ud)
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

static int post_activation_info(const uint8_t *info_xml, size_t n, plist_t *record_out)
{
    struct buf resp = {0};
    CURL *c = curl_easy_init();
    if (!c) return EX_INTERNAL;

    char *escaped = curl_easy_escape(c, (const char *)info_xml, (int)n);
    if (!escaped) { curl_easy_cleanup(c); return EX_INTERNAL; }

    size_t blen = strlen(escaped) + 16;
    char *body = malloc(blen);
    snprintf(body, blen, "activation-info=%s", escaped);
    curl_free(escaped);

    struct curl_slist *h =
        curl_slist_append(NULL, "Content-Type: application/x-www-form-urlencoded");
    curl_easy_setopt(c, CURLOPT_URL, ALBERT_ACTIVATE);
    curl_easy_setopt(c, CURLOPT_POST, 1L);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)strlen(body));
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, h);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, act_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "iOS Device Activator (MobileActivation)");

    CURLcode cr = curl_easy_perform(c);
    long status = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(h);
    curl_easy_cleanup(c);
    free(body);

    if (cr != CURLE_OK) { free(resp.p); return EX_TSS; }
    if (status != 200) {
        log_error("albert HTTP %ld: %.*s", status,
                  (int)(resp.n > 400 ? 400 : resp.n), resp.p ? (char *)resp.p : "");
        free(resp.p);
        return EX_TSS;
    }

    plist_t doc = NULL;
    if (tp_plist_from_memory((char *)resp.p, (uint32_t)resp.n, &doc, NULL) != 0) {
        log_error("albert response not a plist; run the fidelity harness");
        free(resp.p);
        return EX_TSS;
    }
    free(resp.p);

    plist_t proto = plist_dict_get_item(doc, "device-activation");
    plist_t rec = proto ? plist_dict_get_item(proto, "activation-record") : NULL;
    if (!rec) {
        plist_t err = plist_dict_get_item(doc, "ErrorKey");
        char *e = NULL;
        if (err) plist_get_string_val(err, &e);
        log_error("no activation-record in response (ErrorKey=%s)", e ? e : "none");
        free(e);
        plist_free(doc);
        return EX_RECORD;
    }
    *record_out = plist_copy(rec);
    plist_free(doc);
    return EX_OK;
}

int path_b_identity_run(const char *udid, const char *ca_bundle, plist_t *record_out)
{
    idevice_t dev = NULL;
    if (idevice_new_with_options(&dev, udid, IDEVICE_LOOKUP_USBMUX) != IDEVICE_E_SUCCESS)
        return EX_DEVICE;

    lockdownd_client_t lck = NULL;
    if (lockdownd_client_new_with_handshake(dev, &lck, "tr4mpass") != LOCKDOWN_E_SUCCESS) {
        idevice_free(dev);
        return EX_DEVICE;
    }
    lockdownd_service_descriptor_t svc = NULL;
    mobileactivation_client_t mac = NULL;
    int rc = EX_OK;

    if (lockdownd_start_service(lck, MOBILEACTIVATION_SERVICE_NAME, &svc) != LOCKDOWN_E_SUCCESS
        || mobileactivation_client_new(dev, svc, &mac) != MOBILEACTIVATION_E_SUCCESS) {
        rc = EX_DEVICE;
        goto out;
    }

    struct act_session s;
    if (act_session_open(mac, &s) != 0) { rc = EX_RECORD; goto out; }
    if (act_session_handshake(&s, ca_bundle) != 0) { rc = EX_TSS; goto sess; }

    plist_t info = NULL;
    if (act_build_activation_info(&s, &info) != 0) { rc = EX_RECORD; goto sess; }

    char *xml = NULL;
    uint32_t xn = 0;
    plist_to_xml(info, &xml, &xn);
    plist_free(info);

    rc = post_activation_info((uint8_t *)xml, xn, record_out);
    free(xml);

sess:
    act_session_close(&s);
out:
    if (mac) mobileactivation_client_free(mac);
    if (svc) lockdownd_service_descriptor_free(svc);
    lockdownd_client_free(lck);
    idevice_free(dev);
    return rc;
}
