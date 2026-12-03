/* report.c — generate the finding document from state + session log, so the
 * write-up is a build artifact rather than something retyped. */
#include "report/report.h"
#include "state/state.h"
#include "util/exitcodes.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void stamp(char *out, size_t n)
{
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

int report_main(const char *udid, const char *log_path, const char *out_path)
{
    struct dev_state s;
    memset(&s, 0, sizeof(s));
    snprintf(s.udid, sizeof(s.udid), "%s", udid);
    if (state_load(&s) != 0) { log_error("no state for %s", udid); return EX_DEVICE; }

    FILE *f = fopen(out_path, "w");
    if (!f) { log_error("cannot write %s", out_path); return EX_INTERNAL; }

    char now[32];
    stamp(now, sizeof(now));

    fprintf(f, "# Hacktivation report — %s\n\n", udid);
    fprintf(f, "Generated: %s\n\n", now);

    fprintf(f, "## Target\n\n");
    fprintf(f, "| Field | Value |\n|---|---|\n");
    fprintf(f, "| UDID | `%s` |\n", s.udid);
    fprintf(f, "| Product | `%s` |\n", s.product);
    fprintf(f, "| Build | `%s` |\n", s.build);
    fprintf(f, "| CPID | `0x%x` |\n", s.cpid);
    fprintf(f, "| BDID | `0x%x` |\n", s.bdid);
    fprintf(f, "| ECID | `%s` |\n", s.ecid_hex);
    fprintf(f, "| ApNonce | `%s` |\n", s.nonce_hex);
    fprintf(f, "| Final stage | `%s` |\n\n", stage_name(s.stage));

    fprintf(f, "## Severity\n\n");
    if (s.stage == ST_DONE) {
        fprintf(f, "**Medium.** BootROM-level code execution on a device past "
                   "its supported window; activation state is user-writable and "
                   "the rootfs seal is broken until the next restore.\n\n");
    } else {
        fprintf(f, "**Informational.** Run incomplete; no security boundary crossed.\n\n");
    }

    fprintf(f, "## State transitions\n\n");
    for (int i = 0; i <= ST_DONE; i++)
        fprintf(f, "- [%s] %s\n", (i <= (int)s.stage) ? "x" : " ", stage_name(i));
    fprintf(f, "\n");

    if (s.last_error[0])
        fprintf(f, "## Last error\n\n```\n%s\n```\n\n", s.last_error);

    fprintf(f, "## Modifications\n\n");
    fprintf(f, "| Change | Applied |\n|---|---|\n");
    fprintf(f, "| Rootfs snapshot deleted | %s |\n", s.snapshot_deleted ? "yes" : "no");
    fprintf(f, "| `mobileactivationd` patched | %s |\n", s.rootfs_patched ? "yes" : "no");
    fprintf(f, "| Activation record written | %s |\n\n", s.record_written ? "yes" : "no");

    fprintf(f, "## Remediation\n\n");
    fprintf(f, "- Re-seal rootfs: restore a signed IPSW with `idevicerestore`.\n");
    fprintf(f, "- Revert daemon only: `tr4mpass rollback --udid %s` while in the ramdisk.\n", udid);
    fprintf(f, "- Re-apply after restore: `tr4mpass bypass --udid %s --ipsw <ipsw> --record <plist>`.\n\n", udid);

    if (log_path) {
        fprintf(f, "## Session log\n\nSource: `%s`\n\n", log_path);
        FILE *l = fopen(log_path, "r");
        if (l) {
            char line[512];
            fprintf(f, "```\n");
            while (fgets(line, sizeof(line), l)) fputs(line, f);
            fprintf(f, "```\n");
            fclose(l);
        } else {
            fprintf(f, "_log not found_\n");
        }
    }

    fclose(f);
    log_info("report written to %s", out_path);
    return EX_OK;
}
