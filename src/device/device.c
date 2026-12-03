#include "device/device.h"
#include "util/log.h"

#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobileactivation.h>
#include <libideviceactivation.h>
#include <plist/plist.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static idevice_t open_dev(const char *udid)
{
    idevice_t dev = NULL;
    if (idevice_new_with_options(&dev, udid, IDEVICE_LOOKUP_USBMUX) != IDEVICE_E_SUCCESS) {
        log_error("device %s not found", udid ? udid : "(any)");
        return NULL;
    }
    return dev;
}

static int query(idevice_t dev, const char *domain, const char *key, char *out, size_t n)
{
    lockdownd_client_t lck = NULL;
    if (lockdownd_client_new_with_handshake(dev, &lck, "hackit") != LOCKDOWN_E_SUCCESS)
        return -1;

    plist_t node = NULL;
    int rc = -1;
    if (lockdownd_get_value(lck, domain, key, &node) == LOCKDOWN_E_SUCCESS && node) {
        char *s = NULL;
        plist_get_string_val(node, &s);
        if (s) { snprintf(out, n, "%s", s); free(s); rc = 0; }
        else if (plist_get_node_type(node) == PLIST_BOOLEAN) {
            uint8_t b = 0;
            plist_get_bool_val(node, &b);
            snprintf(out, n, "%s", b ? "true" : "false");
            rc = 0;
        }
        plist_free(node);
    }
    lockdownd_client_free(lck);
    return rc;
}

int device_lockdown_get(const char *udid, const char *domain,
                        const char *key, char *out, size_t n)
{
    idevice_t dev = open_dev(udid);
    if (!dev) return -1;
    int rc = query(dev, domain, key, out, n);
    idevice_free(dev);
    return rc;
}

int device_info_get(const char *udid, struct device_info *out)
{
    memset(out, 0, sizeof(*out));
    idevice_t dev = open_dev(udid);
    if (!dev) return -1;

    char buf[64];
    int rc = -1;

    if (query(dev, NULL, "UniqueDeviceID", out->udid, sizeof(out->udid)) != 0) goto done;
    if (query(dev, NULL, "ProductType", out->product_type, sizeof(out->product_type)) != 0) goto done;
    query(dev, NULL, "HardwareModel", out->hw_model, sizeof(out->hw_model));
    snprintf(out->hardware_model, sizeof(out->hardware_model), "%s", out->hw_model);
    query(dev, NULL, "SerialNumber", out->serial, sizeof(out->serial));
    query(dev, NULL, "InternationalMobileEquipmentIdentity", out->imei, sizeof(out->imei));
    query(dev, NULL, "MobileEquipmentIdentifier", out->meid, sizeof(out->meid));
    if (query(dev, NULL, "BuildVersion", out->build, sizeof(out->build)) != 0) goto done;

    lockdownd_client_t lck = NULL;
    if (lockdownd_client_new_with_handshake(dev, &lck, "hackit") == LOCKDOWN_E_SUCCESS) {
        plist_t n = NULL;
        if (lockdownd_get_value(lck, NULL, "ChipID", &n) == LOCKDOWN_E_SUCCESS && n) {
            uint64_t v = 0; plist_get_uint_val(n, &v); out->cpid = (uint32_t)v; plist_free(n);
        }
        if (lockdownd_get_value(lck, NULL, "BoardId", &n) == LOCKDOWN_E_SUCCESS && n) {
            uint64_t v = 0; plist_get_uint_val(n, &v); out->bdid = (uint32_t)v; plist_free(n);
        }
        if (lockdownd_get_value(lck, NULL, "UniqueChipID", &n) == LOCKDOWN_E_SUCCESS && n) {
            uint64_t v = 0; plist_get_uint_val(n, &v); out->ecid = v; plist_free(n);
        }
        lockdownd_client_free(lck);
    }
    if (!out->cpid) { log_error("device reported no ChipID"); goto done; }

    if (query(dev, NULL, "ProductVersion", buf, sizeof(buf)) == 0)
        out->ios_major = (uint32_t)atoi(buf);

    if (query(dev, "com.apple.mobile.iTunes", "PasscodeSet", buf, sizeof(buf)) == 0)
        out->passcode_set = !strcmp(buf, "true");

    rc = 0;
done:
    idevice_free(dev);
    return rc;
}

int device_activation_state(const char *udid, char *out, size_t n)
{
    idevice_t dev = open_dev(udid);
    if (!dev) return -1;
    lockdownd_client_t lck = NULL;
    if (lockdownd_client_new_with_handshake(dev, &lck, "hackit") != LOCKDOWN_E_SUCCESS) {
        idevice_free(dev);
        return -1;
    }
    lockdownd_service_descriptor_t svc = NULL;
    mobileactivation_client_t mac = NULL;
    int rc = -1;
    if (lockdownd_start_service(lck, "com.apple.mobileactivationd", &svc) == LOCKDOWN_E_SUCCESS
        && mobileactivation_client_new(dev, svc, &mac) == MOBILEACTIVATION_E_SUCCESS) {
        plist_t st = NULL;
        if (mobileactivation_get_activation_state(mac, &st) == MOBILEACTIVATION_E_SUCCESS && st) {
            char *s = NULL;
            plist_get_string_val(st, &s);
            if (s) { snprintf(out, n, "%s", s); free(s); rc = 0; }
            plist_free(st);
        }
        mobileactivation_client_free(mac);
    }
    if (svc) lockdownd_service_descriptor_free(svc);
    lockdownd_client_free(lck);
    idevice_free(dev);
    return rc;
}

int device_list(char ***udids, size_t *n)
{
    char **list = NULL;
    *n = 0;
    int count = 0;
    if (idevice_get_device_list(&list, &count) < 0) return -1;
    *udids = calloc((size_t)(count ? count : 1), sizeof(char *));
    for (int i = 0; i < count; i++) {
        (*udids)[i] = strdup(list[i]);
        (*n)++;
    }
    idevice_device_list_free(list);
    return 0;
}
