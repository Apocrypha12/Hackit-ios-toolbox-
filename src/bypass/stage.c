#include "bypass/stage.h"
#include "util/log.h"

#include <stdio.h>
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
"mkdir -p /mnt2/var/mobile/Library/mad/activation_records\n"
"mkdir -p /mnt2/var/mobile/Library/FairPlay/iTunes_Control/iTunes\n"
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
    return 0;
}

int stage_interpret_output(const char *line)
{
    if (strstr(line, "DATA_MOUNT_FAILED")) {
        log_error("data mount failed - passcode/SEP state, not a mount bug");
        return 2;
    }
    if (strstr(line, "STAGE_OK")) return 0;
    return -1;
}
