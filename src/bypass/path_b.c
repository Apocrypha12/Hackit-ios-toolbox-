#include "bypass/path_b.h"
#include "bypass/path_b_compat.h"
#include "bypass/path_b_identity.h"
#include "activation/record.h"
#include "activation/signer.h"
#include "util/exitcodes.h"
#include "util/fs.h"
#include "util/log.h"

#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobileactivation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int activate_with(mobileactivation_client_t mac, plist_t rec, plist_t headers)
{
    return mobileactivation_activate_with_session(mac, rec, headers) == MOBILEACTIVATION_E_SUCCESS
           ? EX_OK : EX_RECORD;
}

int path_b_run(const struct pb_opts *o)
{
    struct device_info di;
    if (device_info_get(o->udid, &di) != 0) return EX_DEVICE;

    if (di_checkm8_vulnerable(&di))
        log_warn("%s is checkm8-vulnerable; Path A is stronger", di.product_type);
    switch (di_usb_mode(o->udid)) {
    case 1:  return log_fail("device in DFU; Path B needs it booted", EX_DEVICE);
    case -1: return log_fail("device disappeared", EX_DEVICE);
    default: break;
    }

    /* Record: supplied, or fetched fresh from the daemon. */
    plist_t rec = NULL;
    if (o->record_path) {
        if (record_load(o->record_path, &rec) != 0) return EX_RECORD;
        log_info("using supplied record %s", o->record_path);
    } else {
        char root[1024];
        snprintf(root, sizeof(root), "%s/AppleRootCA-G3.pem", certs_dir());
        int rc = path_b_identity_run(o->udid, root, &rec);
        if (rc != EX_OK) return rc;
        log_info("record fetched from albert");
    }

    /* Fill the blobs upstream leaves empty. */
    int missing = record_count_empty(rec);
    if (missing) log_warn("%d blob(s) empty before signing", missing);

    if (o->sign) {
        const char *key = o->signing_key ? o->signing_key : getenv("TR4MPASS_SIGNING_KEY");
        if (signer_load(key) == 0) signer_sign(rec);
        else log_warn("no signing key; record keeps whatever signatures it arrived with");
    }

    char root[1024];
    snprintf(root, sizeof(root), "%s/AppleRootCA-G3.pem", certs_dir());
    char *root_pem = NULL;
    if (read_file(root, &root_pem) == 0) {
        /* Expected to fail for self-signed records — that is the signal. */
        if (record_verify(rec, root_pem, NULL) == 0)
            log_info("record verifies against Apple's root");
        else
            log_warn("record does not verify (origin=%s) — needs a patched daemon",
                     signer_origin());
        free(root_pem);
    }

    if (o->out_record && record_save(rec, o->out_record) != 0) {
        plist_free(rec);
        return EX_RECORD;
    }

    if (o->dry_run) { plist_free(rec); return EX_OK; }

    idevice_t dev = NULL;
    if (idevice_new_with_options(&dev, o->udid, IDEVICE_LOOKUP_USBMUX) != IDEVICE_E_SUCCESS) {
        plist_free(rec);
        return EX_DEVICE;
    }
    lockdownd_client_t lck = NULL;
    if (lockdownd_client_new_with_handshake(dev, &lck, "tr4mpass") != LOCKDOWN_E_SUCCESS) {
        idevice_free(dev);
        plist_free(rec);
        return EX_DEVICE;
    }
    lockdownd_service_descriptor_t svc = NULL;
    mobileactivation_client_t mac = NULL;
    int rc = EX_DEVICE;
    if (lockdownd_start_service(lck, MOBILEACTIVATION_SERVICE_NAME, &svc) == LOCKDOWN_E_SUCCESS
        && mobileactivation_client_new(dev, svc, &mac) == MOBILEACTIVATION_E_SUCCESS)
        rc = activate_with(mac, rec, NULL);

    if (rc == EX_OK) log_info("activation accepted by the daemon");
    else log_error("daemon rejected the record (EX_RECORD)");

    if (mac) mobileactivation_client_free(mac);
    if (svc) lockdownd_service_descriptor_free(svc);
    lockdownd_client_free(lck);
    idevice_free(dev);
    plist_free(rec);
    return rc;
}
