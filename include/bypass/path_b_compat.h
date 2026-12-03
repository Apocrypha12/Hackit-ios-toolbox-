#ifndef PATH_B_COMPAT_H
#define PATH_B_COMPAT_H

#include "device/device.h"
#include "device/chip_db.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* Path B was written against the old flat device struct. These adapt the new
 * one without reintroducing the fields — chip class and USB mode both have
 * real sources now and should not be cached on the device. */

static inline bool di_checkm8_vulnerable(const struct device_info *di)
{
    const struct chip_db_entry *e = chip_db_lookup(di->cpid, di->bdid);
    return e && e->cls != EXPLOIT_NONE;
}

/* Tri-state: 1 = DFU/recovery (lockdown dead, USB device present),
 * 0 = booted, -1 = no device at all. */
static inline int di_usb_mode(const char *udid)
{
    struct device_info probe;
    if (device_info_get(udid, &probe) == 0) return 0;

    char **list = NULL;
    size_t n = 0;
    int present = 0;
    if (device_list(&list, &n) == 0) {
        for (size_t i = 0; i < n; i++) {
            if (!udid || !strcmp(list[i], udid)) present = 1;
            free(list[i]);
        }
        free(list);
    }
    return present ? 1 : -1;
}

#endif
