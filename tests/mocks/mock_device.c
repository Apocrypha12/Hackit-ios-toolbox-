#include "device/device.h"
#include "mocks/mock_control.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int mock_calls_device_info = 0;
static int g_device_present = 1;
static int g_device_reachable = 1;

void mock_device_set_reachable(int present, int reachable)
{
    g_device_present = present;
    g_device_reachable = reachable;
}

int device_info_get(const char *udid, struct device_info *out)
{
    mock_calls_device_info++;
    if (!out || !g_device_present || !g_device_reachable) return -1;
    memset(out, 0, sizeof(*out));
    snprintf(out->udid, sizeof(out->udid), "%s", udid ? udid : "mock-udid");
    snprintf(out->product_type, sizeof(out->product_type), "iPhone10,3");
    snprintf(out->hw_model, sizeof(out->hw_model), "d22ap");
    snprintf(out->build, sizeof(out->build), "16G77");
    out->cpid = 0x8015;
    out->bdid = 0x0A;
    out->ecid = 0x001A2B3C4D5E6F70ULL;
    out->ios_major = 16;
    out->passcode_set = 0;
    return 0;
}

int device_lockdown_get(const char *udid, const char *domain,
                        const char *key, char *out, size_t n)
{
    (void)udid; (void)domain;
    if (!out || n == 0) return -1;
    if (key && !strcmp(key, "PasscodeSet")) {
        snprintf(out, n, "false");
        return 0;
    }
    if (key && !strcmp(key, "AKSIdentity")) {
        snprintf(out, n, "0");
        return 0;
    }
    snprintf(out, n, "0");
    return 0;
}

int device_activation_state(const char *udid, char *out, size_t n)
{
    (void)udid;
    if (!out || n == 0) return -1;
    snprintf(out, n, "Unactivated");
    return 0;
}

int device_list(char ***udids, size_t *n)
{
    if (!udids || !n) return -1;
    *udids = calloc(1, sizeof(char *));
    (*udids)[0] = strdup("mock-udid");
    *n = 1;
    return 0;
}
