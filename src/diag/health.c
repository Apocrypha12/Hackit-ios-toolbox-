/* health.c — preflight the host configuration. */
#include "diag/health.h"
#include "util/cli.h"
#include "util/exitcodes.h"
#include "trust/img4.h"
#include "trust/patch.h"

#include <libirecovery.h>
#include <libimobiledevice/libimobiledevice.h>
#include <openssl/opensslv.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>

static int g_fail, g_warn;

static void ok(const char *k, const char *fmt, ...)
{
    char v[512];
    va_list ap; va_start(ap, fmt); vsnprintf(v, sizeof(v), fmt, ap); va_end(ap);
    cli_field(k, "%s", v);
}

static void bad(const char *k, const char *fmt, ...)
{
    char v[512];
    va_list ap; va_start(ap, fmt); vsnprintf(v, sizeof(v), fmt, ap); va_end(ap);
    cli_field(k, "FAIL %s", v);
    g_fail++;
}

static void warn(const char *k, const char *fmt, ...)
{
    char v[512];
    va_list ap; va_start(ap, fmt); vsnprintf(v, sizeof(v), fmt, ap); va_end(ap);
    cli_field(k, "WARN %s", v);
    g_warn++;
}

static int have(const char *bin)
{
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", bin);
    return system(cmd) == 0;
}

int health_main(struct cli *c)
{
    (void)c;
    cli_begin("hackit-health-check");

    if (access("/etc/udev/rules.d/99-dfu.rules", R_OK) == 0 ||
        access("/etc/udev/rules.d/39-libirecovery.rules", R_OK) == 0 ||
        access("/usr/lib/udev/rules.d/39-libirecovery.rules", R_OK) == 0 ||
        access("/lib/udev/rules.d/39-libirecovery.rules", R_OK) == 0)
        ok("udev.dfu_rule", "present");
    else
        bad("udev.dfu_rule", "missing; run `make install-udev` or DFU needs root");

    if (system("systemctl is-active --quiet usbmuxd 2>/dev/null") == 0)
        ok("usbmuxd", "running (will be suspended during DFU)");
    else if (have("usbmuxd"))
        warn("usbmuxd", "installed but not running; idevice tools will fail");
    else
        bad("usbmuxd", "not installed");

    struct { const char *bin; const char *why; int fatal; } tools[] = {
        { "ideviceinfo",      "lockdown queries", 1 },
        { "idevicesyslog",    "log capture",      0 },
        { "idevicerestore",   "restore-path work",0 },
        { "iproxy",           "ramdisk SSH",      1 },
        { "ssh",              "ramdisk SSH",      1 },
    };
    for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
        char k[64];
        snprintf(k, sizeof(k), "tool.%s", tools[i].bin);
        if (have(tools[i].bin)) ok(k, "found");
        else if (tools[i].fatal) bad(k, "missing — %s", tools[i].why);
        else warn(k, "missing — %s", tools[i].why);
    }

    char im[128];
    if (img4_available(im, sizeof(im)) == 0) ok("tool.img4", "found");
    else bad("tool.img4", "%s", im);

    const char *g = getenv("TR4MPASS_GASTER");
    if ((g && access(g, X_OK) == 0) || have("gaster"))
        ok("exploit.engine", "gaster available");
    else
        warn("exploit.engine", "no gaster; falling back to internal checkm8 "
             "(lower leak rate on some host controllers)");

    char pdir[512];
    snprintf(pdir, sizeof(pdir), "%s", patch_dir());
    struct statvfs vfs;
    if (statvfs(pdir, &vfs) == 0) {
        unsigned long long free_mb =
            (unsigned long long)vfs.f_bavail * vfs.f_frsize / (1024 * 1024);
        if (free_mb < 4096) bad("disk.free", "%llu MiB — IPSWs need ~8 GiB", free_mb);
        else ok("disk.free", "%llu MiB", free_mb);
    } else {
        warn("disk.free", "cannot stat %s", pdir);
    }

    ok("lib.irecovery", "%s", irecv_version());
    ok("lib.openssl", "%s", OPENSSL_VERSION_TEXT);

    if (access("/dev/urandom", R_OK) == 0) ok("entropy", "urandom readable");
    else bad("entropy", "/dev/urandom unreadable; nonce generation fails");

    const char *cap = getenv("TR4MPASS_CAPTURE_DIR");
    if (!cap) warn("captures", "TR4MPASS_CAPTURE_DIR unset; replay tests will skip");
    else if (access(cap, W_OK) == 0) ok("captures", "%s writable", cap);
    else bad("captures", "%s not writable", cap);

    cli_field("failures", "%d", g_fail);
    cli_field("warnings", "%d", g_warn);
    int rc = g_fail ? EX_INTERNAL : EX_OK;
    cli_end(rc);
    return rc;
}
