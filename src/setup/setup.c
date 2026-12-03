/* setup.c — idempotent host preparation. Safe to run repeatedly. */
#include "setup/setup.h"
#include "util/cli.h"
#include "util/config.h"
#include "util/exitcodes.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static int run(const char *cmd) { return system(cmd) == 0 ? 0 : -1; }

int setup_main(struct cli *c)
{
    int fails = 0;
    cli_begin("setup");

    const char *dirs[] = { "/var/log/hackit", NULL };
    char state[512], cfg[512], cap[512];
    snprintf(state, sizeof(state), "%s/.local/state/hackit", getenv("HOME") ?: "/tmp");
    snprintf(cfg, sizeof(cfg), "%s/.config/hackit", getenv("HOME") ?: "/tmp");
    snprintf(cap, sizeof(cap), "%s/captures", getenv("HOME") ?: "/tmp");

    struct { const char *p; int mode; } mk[] = {
        { state, 0700 }, { cfg, 0700 }, { cap, 0700 }, { dirs[0], 0755 },
    };
    for (size_t i = 0; i < sizeof(mk) / sizeof(mk[0]); i++) {
        if (mkdir(mk[i].p, (mode_t)mk[i].mode) == 0 || access(mk[i].p, F_OK) == 0)
            cli_field("dir", "%s ok", mk[i].p);
        else { cli_field("dir", "%s FAILED", mk[i].p); fails++; }
    }

    if (access("/etc/udev/rules.d/99-dfu.rules", R_OK) != 0) {
        if (run("install -m 0644 etc/udev/99-dfu.rules /etc/udev/rules.d/ "
                "&& udevadm control --reload-rules") == 0)
            cli_field("udev", "installed");
        else { cli_field("udev", "install failed (needs root)"); fails++; }
    } else cli_field("udev", "present");

    if (run("systemctl start usbmuxd 2>/dev/null") == 0) cli_field("usbmuxd", "started");
    else cli_field("usbmuxd", "start failed");

    if (access("certs/AppleRootCA-G3.pem", R_OK) == 0) cli_field("certs", "present");
    else if (run("./certs/fetch.sh") == 0) cli_field("certs", "fetched");
    else { cli_field("certs", "fetch failed"); fails++; }

    if (c->dry_run) { cli_field("mode", "dry run"); }

    cli_end(fails ? EX_INTERNAL : EX_OK);
    return fails ? EX_INTERNAL : EX_OK;
}
