#ifndef DEVICE_H
#define DEVICE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>

#define DEVICE_FIELD_LEN 128

struct device_info {
    idevice_t handle;
    lockdownd_client_t lockdown;
    char udid[64];
    char product_type[32];
    char hw_model[32];
    char hardware_model[32];
    char serial[32];
    char imei[32];
    char meid[32];
    char build[24];
    uint32_t cpid;
    uint32_t bdid;
    uint32_t ios_major;
    uint64_t ecid;
    bool passcode_set;
};

typedef struct device_info device_info_t;

/* Lockdown over usbmuxd. Works on a hello-screen device; must run before DFU. */
int device_info_get(const char *udid, struct device_info *out);
int device_lockdown_get(const char *udid, const char *domain,
                        const char *key, char *out, size_t n);
int device_activation_state(const char *udid, char *out, size_t n);
int device_list(char ***udids, size_t *n);

#endif
