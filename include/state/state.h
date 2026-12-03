#ifndef STATE_H
#define STATE_H

#include <stdint.h>
#include <stdbool.h>

enum pa_stage {
    ST_NONE = 0,
    ST_PREFLIGHT, ST_DFU, ST_PWNED, ST_TICKET,
    ST_RAMDISK_BOOT, ST_MOUNTED, ST_PATCHED, ST_RECORD_WRITTEN, ST_DONE,
    ST_FAILED,
};

struct dev_state {
    char     udid[64];
    char     product[48];
    char     build[24];
    char     ecid_hex[20];
    char     nonce_hex[65];
    enum pa_stage stage;
    uint32_t cpid;
    uint32_t bdid;
    char     last_error[192];
    bool     rootfs_patched;
    bool     snapshot_deleted;
    bool     record_written;
};

int  state_open(const char *udid, int *lock_fd);       /* flock, exclusive */
int  state_load(struct dev_state *s);
int  state_save(const struct dev_state *s);
void state_close(int lock_fd);
int  state_rollback(struct dev_state *s);              /* undo in reverse */
const char *stage_name(enum pa_stage s);

#endif
