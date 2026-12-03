#include "ipsw/ipsw.h"
#include "trust/manifest.h"
#include "util/fs.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ipsw_mount_dmg(const char *dmg, const char *mnt)
{
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "mount -o loop,ro '%s' '%s' 2>/dev/null || "
             "hdiutil attach -readonly -mountpoint '%s' '%s' >/dev/null 2>&1",
             dmg, mnt, mnt, dmg);
    if (system(cmd) != 0) { log_error("cannot mount %s", dmg); return -1; }
    return 0;
}

int ipsw_umount(const char *mnt)
{
    char cmd[2048];
    snprintf(cmd, sizeof(cmd),
             "umount '%s' 2>/dev/null || hdiutil detach '%s' >/dev/null 2>&1", mnt, mnt);
    return system(cmd) == 0 ? 0 : -1;
}

int ipsw_extract(const char *ipsw_path, const char *work_dir, char *dir, size_t dn)
{
    snprintf(dir, dn, "%s/ipsw", work_dir);
    if (mkdir_p(dir, 0700) != 0) return -1;

    char cmd[2048];
    snprintf(cmd, sizeof(cmd), "unzip -o -q '%s' -d '%s'", ipsw_path, dir);
    if (system(cmd) != 0) { log_error("unzip of %s failed", ipsw_path); return -1; }
    return 0;
}

int ipsw_components(const char *ipsw_dir, const char *work_dir, plist_t ident)
{
    struct { const char *man; const char *out; } comps[] = {
        { "iBSS",          "iBSS.img4" },
        { "iBEC",          "iBEC.img4" },
        { "DeviceTree",    "DeviceTree.img4" },
        { "RestoreRamDisk","ramdisk.img4" },
        { "KernelCache",   "kernelcache.img4" },
    };
    int rc = 0;
    for (size_t i = 0; i < sizeof(comps) / sizeof(comps[0]); i++) {
        char out[1024];
        snprintf(out, sizeof(out), "%s/%s", work_dir, comps[i].out);
        if (manifest_extract_component(ipsw_dir, ident, comps[i].man, out) != 0) {
            log_warn("could not extract %s", comps[i].man);
            if (!strcmp(comps[i].man, "iBSS") || !strcmp(comps[i].man, "iBEC") ||
                !strcmp(comps[i].man, "RestoreRamDisk") || !strcmp(comps[i].man, "KernelCache"))
                rc = -1;
        }
    }

    /* Rootfs DMG -> /usr/libexec/mobileactivationd */
    plist_t man = plist_dict_get_item(ident, "Manifest");
    plist_t os = man ? plist_dict_get_item(man, "OS") : NULL;
    plist_t info = os ? plist_dict_get_item(os, "Info") : NULL;
    plist_t p = info ? plist_dict_get_item(info, "Path") : NULL;
    if (!p) { log_warn("manifest has no OS entry"); return rc; }

    char *rel = NULL;
    plist_get_string_val(p, &rel);
    char dmg[1024];
    snprintf(dmg, sizeof(dmg), "%s/%s", ipsw_dir, rel);
    free(rel);

    char mnt[512];
    snprintf(mnt, sizeof(mnt), "%s/rootfs", work_dir);
    mkdir_p(mnt, 0755);
    if (ipsw_mount_dmg(dmg, mnt) == 0) {
        char src[1024], dst[1024], cmd[2048];
        snprintf(src, sizeof(src), "%s/usr/libexec/mobileactivationd", mnt);
        snprintf(dst, sizeof(dst), "%s/mobileactivationd", work_dir);
        snprintf(cmd, sizeof(cmd), "cp -p '%s' '%s'", src, dst);
        if (system(cmd) != 0) { log_warn("daemon not in rootfs"); rc = -1; }
        ipsw_umount(mnt);
    } else {
        rc = -1;
    }
    return rc;
}
