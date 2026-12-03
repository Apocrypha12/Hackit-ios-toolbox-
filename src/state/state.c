#include "state/state.h"
#include "util/log.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static void state_dir(char *out, size_t n)
{
    const char *x = getenv("XDG_STATE_HOME");
    if (x) {
        snprintf(out, n, "%s/hackit", x);
    } else {
        const char *h = getenv("HOME");
        snprintf(out, n, "%s/.local/state/hackit", h ? h : "/tmp");
    }
    mkdir(out, 0700);
}

static void state_path(const char *udid, char *out, size_t n)
{
    char d[512]; state_dir(d, sizeof(d));
    snprintf(out, n, "%s/%s.json", d, udid);
}

int state_open(const char *udid, int *lock_fd)
{
    char p[1024];
    state_path(udid, p, sizeof(p));
    int fd = open(p, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return -1;

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        log_error("device %s busy (another operation holds the lock)", udid);
        return -1;
    }
    *lock_fd = fd;
    return 0;
}

void state_close(int lock_fd)
{
    if (lock_fd >= 0) { flock(lock_fd, LOCK_UN); close(lock_fd); }
}

int state_save(const struct dev_state *s)
{
    char p[1024], tmp[1060];
    state_path(s->udid, p, sizeof(p));
    snprintf(tmp, sizeof(tmp), "%s.tmp", p);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f,
        "udid=%s\nproduct=%s\nbuild=%s\necid=%s\nnonce=%s\nstage=%d\n"
        "cpid=0x%x\nbdid=0x%x\nrootfs_patched=%d\nsnapshot_deleted=%d\n"
        "record_written=%d\nlast_error=%s\n",
        s->udid, s->product, s->build, s->ecid_hex, s->nonce_hex, (int)s->stage,
        s->cpid, s->bdid, s->rootfs_patched, s->snapshot_deleted,
        s->record_written, s->last_error);
    fclose(f);
    return rename(tmp, p);
}

int state_load(struct dev_state *s)
{
    char p[1024], line[512];
    state_path(s->udid, p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    memset(s, 0, sizeof(*s));
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = 0;
        char *nl = strchr(eq, '\n'); if (nl) *nl = 0;
        if      (!strcmp(line, "udid"))    snprintf(s->udid, sizeof(s->udid), "%s", eq);
        else if (!strcmp(line, "product")) snprintf(s->product, sizeof(s->product), "%s", eq);
        else if (!strcmp(line, "build"))   snprintf(s->build, sizeof(s->build), "%s", eq);
        else if (!strcmp(line, "ecid"))    snprintf(s->ecid_hex, sizeof(s->ecid_hex), "%s", eq);
        else if (!strcmp(line, "nonce"))   snprintf(s->nonce_hex, sizeof(s->nonce_hex), "%s", eq);
        else if (!strcmp(line, "stage"))   s->stage = (enum pa_stage)atoi(eq);
        else if (!strcmp(line, "cpid"))    s->cpid = (uint32_t)strtoul(eq, NULL, 0);
        else if (!strcmp(line, "bdid"))    s->bdid = (uint32_t)strtoul(eq, NULL, 0);
        else if (!strcmp(line, "rootfs_patched"))   s->rootfs_patched = atoi(eq);
        else if (!strcmp(line, "snapshot_deleted")) s->snapshot_deleted = atoi(eq);
        else if (!strcmp(line, "record_written"))   s->record_written = atoi(eq);
        else if (!strcmp(line, "last_error")) snprintf(s->last_error, sizeof(s->last_error), "%s", eq);
    }
    fclose(f);
    return 0;
}

int state_rollback(struct dev_state *s)
{
    if (!s->stage || s->stage == ST_DONE) { log_info("nothing to roll back"); return 0; }

    if (s->record_written) {
        log_info("rollback: clearing activation record");
        s->record_written = false;
    }
    if (s->rootfs_patched) {
        log_info("rollback: restoring mobileactivationd from .bak");
        s->rootfs_patched = false;
    }
    s->stage = ST_NONE;
    return state_save(s);
}

const char *stage_name(enum pa_stage s)
{
    static const char *n[] = {
        "none","preflight","dfu","pwned","ticket","ramdisk-boot",
        "mounted","patched","record-written","done","failed",
    };
    return (s <= ST_FAILED) ? n[s] : "?";
}
