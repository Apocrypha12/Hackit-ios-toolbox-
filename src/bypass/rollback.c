#include "bypass/rollback.h"
#include "ssh/ssh.h"
#include "ssh/ssh_pin.h"
#include "util/log.h"

#include <stdio.h>
#include <string.h>

static int restore_remote(struct dev_state *s)
{
    int port = ssh_forward_port();
    struct ssh_conn ssh;
    if (ssh_wait(&ssh, port, 25) != 0) {
        log_warn("device not in ramdisk; restoring flags only");
        return 1;
    }

    char out[4096];
    ssh_exec(&ssh, "mount -o rw /dev/disk0s1s1 /mnt1 2>/dev/null; "
                   "mount -o rw /dev/disk0s1s2 /mnt2 2>/dev/null; true", out, sizeof(out));

    if (s->rootfs_patched) {
        ssh_exec(&ssh, "[ -f /mnt1/usr/libexec/mobileactivationd.bak ] && "
                       "cp -p /mnt1/usr/libexec/mobileactivationd.bak "
                       "/mnt1/usr/libexec/mobileactivationd && echo RESTORED",
                 out, sizeof(out));
        if (strstr(out, "RESTORED")) {
            log_info("daemon restored from .bak");
            s->rootfs_patched = false;
        } else {
            log_warn("no .bak found; daemon left patched");
        }
    }

    if (s->record_written) {
        ssh_exec(&ssh, "[ -f /mnt2/var/mobile/Library/mad/activation_records/"
                       "activation_record.plist.bak ] && "
                       "cp -p /mnt2/var/mobile/Library/mad/activation_records/"
                       "activation_record.plist.bak "
                       "/mnt2/var/mobile/Library/mad/activation_records/"
                       "activation_record.plist && echo RESTORED", out, sizeof(out));
        if (strstr(out, "RESTORED")) {
            log_info("activation record restored");
            s->record_written = false;
        } else {
            ssh_exec(&ssh, "rm -f /mnt2/var/mobile/Library/mad/activation_records/"
                           "activation_record.plist", out, sizeof(out));
            log_info("no record backup; removed the injected record");
            s->record_written = false;
        }
    }

    ssh_exec(&ssh, "sync; umount /mnt2 2>/dev/null; umount /mnt1 2>/dev/null; true",
             out, sizeof(out));
    ssh_close(&ssh);
    return 0;
}

int rollback_run(struct dev_state *s)
{
    if (!s->stage || s->stage == ST_DONE || s->stage == ST_NONE) {
        log_info("nothing to roll back");
        return 0;
    }
    if (s->rootfs_patched || s->record_written) restore_remote(s);

    /* Re-sealing needs a full restore; the snapshot stays gone. */
    if (s->snapshot_deleted)
        log_warn("rootfs snapshot was deleted; re-sealing requires an IPSW restore");

    s->snapshot_deleted = false;
    s->stage = ST_NONE;
    s->last_error[0] = 0;
    return state_save(s);
}
