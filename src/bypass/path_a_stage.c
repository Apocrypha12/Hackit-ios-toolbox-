/* Snapshot-aware staging. Rootfs is a sealed APFS snapshot: patching the
 * device node without deleting the snapshot leaves the patch invisible on the
 * next boot, because iBoot boots the snapshot. The record lives on data, not
 * rootfs — the original mount target was wrong. */
#include "bypass/stage.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char k_script[] =
"set -eu\n"
"MNT=${1:-/mnt1}\n"
"DEV=/dev/disk0s1s1\n"
"DATA=/dev/disk0s1s2\n"
"apfs_snapshot list \"$DEV\" || true\n"
"apfs_snapshot delete_all \"$DEV\" 2>/dev/null || true\n"
"mount -o rw,noatime \"$DEV\" \"$MNT\"\n"
"mkdir -p /mnt2\n"
"mount -o rw,noatime \"$DATA\" /mnt2 || { echo 'DATA_MOUNT_FAILED' >&2; exit 2; }\n"
"MAD=\"$MNT/usr/libexec/mobileactivationd\"\n"
"[ -f \"$MAD.bak\" ] || cp -p \"$MAD\" \"$MAD.bak\"\n"
"rm -f /mnt2/var/mobile/Library/Preferences/com.apple.mobileactivationd.plist\n"
"for d in /mnt2/var/mobile/Library/mad/activation_records "
"         /mnt2/var/mobile/Library/FairPlay/iTunes_Control/iTunes; do\n"
"  mkdir -p \"$d\"\n"
"done\n"
"sync\n"
"echo STAGE_OK\n";

int stage_upload_script(const char *local_dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/stage.sh", local_dir);
    FILE *f = fopen(path, "w");
    if (!f) { log_error("cannot write %s", path); return -1; }
    fputs(k_script, f);
    fclose(f);
    chmod(path, 0755);
    log_info("stage script written to %s", path);
    return 0;
}

int stage_interpret_output(const char *line)
{
    if (strstr(line, "DATA_MOUNT_FAILED")) {
        log_error("data mount failed — passcode/SEP state, not a mount bug");
        return 2;
    }
    if (strstr(line, "STAGE_OK")) { log_info("stage complete"); return 0; }
    return -1;
}
