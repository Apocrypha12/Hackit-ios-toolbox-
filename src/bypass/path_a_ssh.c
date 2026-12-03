/*
 * path_a_ssh.c -- SSH/SCP jailbreak layer for Path A.
 *
 * After the ramdisk boots with dropbear listening on localhost:2222,
 * this module opens an SSH session and runs the commands that remount
 * the rootfs rw, apply AMFI patches, and stage mobileactivationd
 * replacement.  The low-level libssh2 plumbing lives in
 * path_a_ssh_helpers.c; everything here is flow control.
 *
 * Dual-password fallback ("alpine" then "TgRam2022") is ported from
 * Onii Ramdisk (github.com/linhonii/onii-ramdisk, Class21.method_15/16).
 * Override via TR4MPASS_SSH_PASSWORDS (comma-separated list).
 * Optional iproxy launch via TR4MPASS_IPROXY=1.
 */

#include "bypass/path_a_internal.h"
#include "bypass/path_a_ssh_internal.h"
#include "device/device.h"
#include "util/log.h"

#include <fcntl.h>     /* O_WRONLY -- used in launch_iproxy */
#include <signal.h>    /* SIGTERM  -- used in iproxy_stop */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAD_REMOTE_PATH   "/mnt1/usr/libexec/mobileactivationd"
#define MAD_BACKUP_CMD    "cp " MAD_REMOTE_PATH " " MAD_REMOTE_PATH ".bak"
#define MAD_CHMOD_CMD     "chmod 755 " MAD_REMOTE_PATH
#define MAD_CHOWN_CMD     "chown 0:0 " MAD_REMOTE_PATH
#define MAD_VERIFY_CMD    "stat -c '%a %U:%G' " MAD_REMOTE_PATH

static const char *
env_or(const char *key, const char *fallback)
{
    const char *v = getenv(key);
    return (v && *v) ? v : fallback;
}

static int
env_port_or(const char *key, int fallback)
{
    const char *v = getenv(key);
    if (!v || !*v)
        return fallback;
    return atoi(v);
}

/*
 * ONII_DEFAULT_PASSWORDS -- Built-in password list ported from Onii Ramdisk.
 * "alpine"    = standard dropbear default (all iOS ramdisks).
 * "TgRam2022" = iBoy/Onii iOS 15-16 ramdisk image password.
 * Override with TR4MPASS_SSH_PASSWORDS=pw1,pw2,...
 */
static const char *ONII_DEFAULT_PASSWORDS[] = {
    "alpine",
    "TgRam2022",
    NULL
};

/*
 * parse_password_list -- Split a comma-separated TR4MPASS_SSH_PASSWORDS
 * value into a NULL-terminated array on the stack.  Returns the number
 * of passwords found (max SSH_PW_MAX), or -1 on empty input.
 */
#define SSH_PW_MAX 8

static int
parse_password_list(const char *csv, char *buf, size_t bufsz,
                    const char **out, int outmax)
{
    int n = 0;
    char *p, *tok;

    if (!csv || !*csv)
        return -1;

    /* copy so we can strtok in place */
    snprintf(buf, bufsz, "%s", csv);
    tok = buf;
    while (n < outmax - 1 && (p = strsep(&tok, ",")) != NULL) {
        if (*p)
            out[n++] = p;
    }
    out[n] = NULL;
    return n;
}

/*
 * launch_iproxy -- Spawn `iproxy <local_port> <device_port>` in the
 * background to set up the USB tunnel before the SSH attempt.
 * Ported from Onii Ramdisk (Class21.method_17): the tool runs
 * `iproxy 2222 22` (standard dropbear) or `iproxy 2222 86` (iOS 16).
 * Controlled by TR4MPASS_IPROXY=1 env var; silently skipped otherwise.
 */
/* PID of the background iproxy process, or -1 if not running. */
static pid_t g_iproxy_pid = -1;

/*
 * iproxy_stop -- Kill and reap any running iproxy child.  Safe to call
 * when g_iproxy_pid == -1 (no-op).  Called at the top of launch_iproxy
 * (prevents accumulation on bypass retries) and from both jailbreak
 * cleanup paths.
 */
static void
iproxy_stop(void)
{
    if (g_iproxy_pid <= 0)
        return;
    kill(g_iproxy_pid, SIGTERM);
    waitpid(g_iproxy_pid, NULL, 0);
    log_debug("path_a_ssh: iproxy (pid %d) stopped", (int)g_iproxy_pid);
    g_iproxy_pid = -1;
}

static void
launch_iproxy(int local_port, int device_port)
{
    char lp[16], dp[16];
    pid_t pid;

    /* Use getenv directly: we need any non-empty value, not a fallback. */
    {
        const char *v = getenv("TR4MPASS_IPROXY");
        if (!v || !*v)
            return;
    }

    /* Kill any previous instance before forking a new one (retry safety). */
    iproxy_stop();

    snprintf(lp, sizeof(lp), "%d", local_port);
    snprintf(dp, sizeof(dp), "%d", device_port);

    log_info("path_a_ssh: launching iproxy %s %s", lp, dp);
    pid = fork();
    if (pid == 0) {
        /* child: replace with iproxy; stdout/stderr to /dev/null */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execlp("iproxy", "iproxy", lp, dp, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        g_iproxy_pid = pid;
        log_debug("path_a_ssh: iproxy started (pid %d)", (int)pid);
        /* Give iproxy a moment to establish the tunnel before SSH connects. */
        usleep(500000);
    } else {
        log_warn("path_a_ssh: fork for iproxy failed -- continuing anyway");
    }
}

/*
 * ssh_connect_onii -- Connect using the Onii-ported dual-password strategy.
 *
 * 1. Reads TR4MPASS_SSH_PASSWORDS (comma-sep) if set, else uses
 *    ONII_DEFAULT_PASSWORDS ["alpine", "TgRam2022"].
 * 2. If TR4MPASS_IPROXY=1, launches `iproxy <port> 22` first.
 * 3. Calls ssh_open_try_passwords with the resolved list.
 */
static int
ssh_connect_onii(ssh_sess_t **sess_out)
{
    const char *host  = env_or("TR4MPASS_SSH_HOST",     "127.0.0.1");
    const char *user  = env_or("TR4MPASS_SSH_USER",     "root");
    const char *pwcsv = getenv("TR4MPASS_SSH_PASSWORDS");
    int port          = env_port_or("TR4MPASS_SSH_PORT", 2222);

    const char *pw_arr[SSH_PW_MAX];
    char        pw_buf[256];
    const char * const *passwords;

    if (pwcsv && *pwcsv &&
        parse_password_list(pwcsv, pw_buf, sizeof(pw_buf),
                            pw_arr, SSH_PW_MAX) > 0) {
        passwords = pw_arr;
        log_info("path_a_ssh: using TR4MPASS_SSH_PASSWORDS override");
    } else {
        passwords = ONII_DEFAULT_PASSWORDS;
        log_info("path_a_ssh: using built-in Onii password list");
    }

    launch_iproxy(port, 22);
    return ssh_open_try_passwords(sess_out, host, port, user, passwords);
}

/*
 * run_required -- Execute a remote command and fail if its exit code is
 * non-zero.  The label is logged with the exit status for diagnostics.
 */
static int
run_required(ssh_sess_t *sess, const char *label, const char *cmd)
{
    int exit_code = -1;

    log_info("path_a_ssh: exec [%s] %s", label, cmd);
    if (ssh_exec(sess, cmd, &exit_code, NULL, 0) != 0) {
        log_error("path_a_ssh: [%s] transport failure", label);
        return -1;
    }
    if (exit_code != 0) {
        log_error("path_a_ssh: [%s] returned exit=%d", label, exit_code);
        return -1;
    }
    return 0;
}

static int
run_optional(ssh_sess_t *sess, const char *label, const char *cmd)
{
    int exit_code = -1;
    if (ssh_exec(sess, cmd, &exit_code, NULL, 0) != 0) {
        log_warn("path_a_ssh: [%s] transport error (continuing)", label);
        return 0;
    }
    if (exit_code != 0)
        log_warn("path_a_ssh: [%s] exit=%d (continuing)", label, exit_code);
    return 0;
}

int
path_a_jailbreak(device_info_t *dev)
{
    ssh_sess_t *sess = NULL;
    int rc = -1;

    (void)dev; /* reserved for future use (UDID/chip lookup) */

    if (ssh_connect_onii(&sess) != 0) {
        log_error("path_a_ssh: jailbreak: SSH connect/auth failed");
        return -1;
    }

    /*
     * Remount rootfs read-write.  On apfs-based devices the first call
     * succeeds; on older hfs ramdisks we fall back.  Only declare
     * failure if neither variant mounts the partition.
     */
    {
        int apfs_rc = -1;
        int hfs_rc  = -1;
        ssh_exec(sess,
                 "/sbin/mount -u -w -t apfs /dev/disk0s1s1 /mnt1",
                 &apfs_rc, NULL, 0);
        if (apfs_rc != 0) {
            ssh_exec(sess,
                     "/sbin/mount -u -w -t hfs /dev/disk0s1s1 /mnt1",
                     &hfs_rc, NULL, 0);
        }
        if (apfs_rc != 0 && hfs_rc != 0) {
            log_error("path_a_ssh: mount: apfs=%d hfs=%d (both failed)",
                      apfs_rc, hfs_rc);
            goto done;
        }
    }

    /*
     * nvram auto-boot=false is advisory: some ramdisks lack an nvram
     * helper, so a non-zero exit is logged and ignored.
     */
    run_optional(sess, "nvram", "/usr/bin/nvram auto-boot=false");

    /* AMFI patch.  Honours TR4MPASS_JBINIT_PATCHER if set. */
    {
        const char *jb = getenv("TR4MPASS_JBINIT_PATCHER");
        const char *cmd = (jb && *jb)
            ? jb
            : "/usr/bin/jbinit --patch-amfi /mnt1/usr/lib/dyld";
        if (run_required(sess, "amfi-patch", cmd) != 0)
            goto done;
    }

    /* Verify mobileactivationd is reachable on disk. */
    if (run_required(sess, "verify-mad",
                     "ls -la " MAD_REMOTE_PATH) != 0)
        goto done;

    rc = 0;

done:
    ssh_close(sess);
    iproxy_stop();
    return rc;
}

static off_t
file_size_of(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
    if (!S_ISREG(st.st_mode))
        return -1;
    return st.st_size;
}

int
path_a_replace_mobileactivationd(device_info_t *dev)
{
    ssh_sess_t *sess = NULL;
    const char *patched;
    char verify_buf[128] = {0};
    int rc = -1;

    (void)dev; /* reserved for future use (UDID/chip lookup) */

    patched = getenv("TR4MPASS_PATCHED_MAD");
    if (!patched || !*patched) {
        log_warn("path_a_ssh: TR4MPASS_PATCHED_MAD is not set -- "
                 "skipping mobileactivationd replacement (will attempt "
                 "direct activation record submission instead)");
        return 0;   /* non-fatal: proceed to step 6 */
    }
    if (file_size_of(patched) < 0) {
        log_warn("path_a_ssh: patched mad '%s' is missing or not a file -- "
                 "skipping replacement", patched);
        return 0;   /* non-fatal */
    }

    if (ssh_connect_onii(&sess) != 0) {
        log_error("path_a_ssh: replace_mad: SSH connect/auth failed");
        return -1;
    }

    if (run_required(sess, "backup-mad", MAD_BACKUP_CMD) != 0)
        goto done;

    log_info("path_a_ssh: SCP upload '%s' -> '%s'", patched, MAD_REMOTE_PATH);
    if (ssh_scp_upload(sess, patched, MAD_REMOTE_PATH, 0755) != 0) {
        log_error("path_a_ssh: SCP upload of patched mad failed");
        goto done;
    }

    if (run_required(sess, "chmod-mad", MAD_CHMOD_CMD) != 0)
        goto done;
    if (run_required(sess, "chown-mad", MAD_CHOWN_CMD) != 0)
        goto done;

    {
        int exit_code = -1;
        if (ssh_exec(sess, MAD_VERIFY_CMD, &exit_code,
                     verify_buf, sizeof(verify_buf)) != 0) {
            log_error("path_a_ssh: verify stat failed (transport)");
            goto done;
        }
        if (exit_code != 0 || strstr(verify_buf, "755") == NULL) {
            log_error("path_a_ssh: mode verification failed: '%s'",
                      verify_buf);
            goto done;
        }
        log_info("path_a_ssh: verified mad stat: %s", verify_buf);
    }

    rc = 0;

done:
    ssh_close(sess);
    iproxy_stop();
    return rc;
}
