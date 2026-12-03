#include "activation/record.h"
#include "bypass/path_a.h"
#include "bypass/preflight.h"
#include "bypass/rollback.h"
#include "device/device.h"
#include "device/chip_db.h"
#include "diag/health.h"
#include "exploit/exploit_backend.h"
#include "report/report.h"
#include "setup/setup.h"
#include "state/state.h"
#include "trust/patch.h"
#include "util/cli.h"
#include "util/config.h"
#include "util/exitcodes.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *arg_val(struct cli *c, const char *flag, const char *dflt)
{
    for (int i = 0; i < c->rest_argc - 1; i++)
        if (!strcmp(c->rest_argv[i], flag)) return c->rest_argv[i + 1];
    return dflt;
}

static int arg_has(struct cli *c, const char *flag)
{
    for (int i = 0; i < c->rest_argc; i++)
        if (!strcmp(c->rest_argv[i], flag)) return 1;
    return 0;
}

static void usage_preflight(void)
{
    cli_usage("tr4mpass", "preflight --udid <udid>");
}

static void usage_bypass(void)
{
    cli_usage("tr4mpass", "bypass --udid <u> --ipsw <file.ipsw> [--record p] [--resume]");
}

static void usage_rollback(void)
{
    cli_usage("tr4mpass", "rollback --udid <udid>");
}

static void usage_verify(void)
{
    cli_usage("tr4mpass", "verify-activation --udid <udid>");
}

static void usage_patch_apply(void)
{
    cli_usage("tr4mpass", "patch-apply --target <bin> --build <b> [--dry-run]");
}

static void usage_patch_gen(void)
{
    cli_usage("tr4mpass", "patch-gen --old <a> --new <b> --build <k> --out <plist> [--product <p>]");
}

static void usage_patch_list(void)
{
    cli_usage("tr4mpass", "patch-list");
}

static void usage_devices(void)
{
    cli_usage("tr4mpass", "devices");
}

static void usage_health(void)
{
    cli_usage("tr4mpass", "health");
}

static void usage_setup(void)
{
    cli_usage("tr4mpass", "setup");
}

static void usage_report(void)
{
    cli_usage("tr4mpass", "report --udid <udid> [--out <report.md>] [--log <log>]");
}

static void usage_config(void)
{
    cli_usage("tr4mpass", "config [set <key> <value>]");
}

static int cmd_preflight(struct cli *c)
{
    if (c->help) { usage_preflight(); return EX_OK; }
    const char *udid = arg_val(c, "--udid", NULL);
    if (!udid) { usage_preflight(); return EX_USAGE; }

    struct pf_result pf;
    if (pf_evaluate(&pf, udid) != 0) { cli_field("error", "%s", pf.reason); return EX_DEVICE; }

    cli_begin("preflight");
    cli_field("verdict", "%d", pf.verdict);
    cli_field("soc", "%s", pf.chip ? pf.chip->soc : "?");
    cli_field("exploit", "%s", pf.chip ? exploit_class_name(pf.chip->cls) : "?");
    cli_field("reason", "%s", pf.reason);
    cli_field("passcode_ever_set", "%d", pf.passcode_ever_set);
    int rc = pf.verdict == PF_OK ? EX_OK : EX_PREFLIGHT;
    cli_end(rc);
    return rc;
}

static int cmd_bypass(struct cli *c)
{
    if (c->help) { usage_bypass(); return EX_OK; }
    struct pa_opts o = {
        .udid = arg_val(c, "--udid", NULL),
        .ipsw_path = arg_val(c, "--ipsw", NULL),
        .record = arg_val(c, "--record", NULL),
        .tss_url = arg_val(c, "--tss-url", config_get("tss.url", NULL)),
        .nonce_hex = arg_val(c, "--nonce", NULL),
        .work_dir = arg_val(c, "--work", config_get("work.dir", "/tmp/hackit-work")),
        .resume = arg_has(c, "--resume"),
        .dry_run = c->dry_run,
        .yes = c->yes,
    };
    if (!o.udid || !o.ipsw_path) {
        usage_bypass();
        return EX_USAGE;
    }
    return pa_run(&o);
}

static int cmd_rollback(struct cli *c)
{
    if (c->help) { usage_rollback(); return EX_OK; }
    const char *udid = arg_val(c, "--udid", NULL);
    if (!udid) { usage_rollback(); return EX_USAGE; }
    int lock = -1;
    if (state_open(udid, &lock) != 0) return EX_DEVICE;
    struct dev_state st;
    memset(&st, 0, sizeof(st));
    snprintf(st.udid, sizeof(st.udid), "%s", udid);
    if (state_load(&st) != 0) { state_close(lock); return EX_DEVICE; }
    int rc = rollback_run(&st);
    state_close(lock);
    cli_begin("rollback");
    cli_field("stage", "%s", stage_name(st.stage));
    cli_end(rc == 0 ? EX_OK : EX_INTERNAL);
    return rc == 0 ? EX_OK : EX_INTERNAL;
}

static int cmd_verify(struct cli *c)
{
    if (c->help) { usage_verify(); return EX_OK; }
    const char *udid = arg_val(c, "--udid", NULL);
    if (!udid) { usage_verify(); return EX_USAGE; }
    char st[64] = {0};
    int rc = device_activation_state(udid, st, sizeof(st));
    cli_begin("verify-activation");
    cli_field("state", "%s", rc == 0 ? st : "unreachable");
    int ok = rc == 0 && !strcmp(st, "Activated");
    cli_end(ok ? EX_OK : EX_PREFLIGHT);
    return ok ? EX_OK : EX_PREFLIGHT;
}

static int cmd_patch_apply(struct cli *c)
{
    if (c->help) { usage_patch_apply(); return EX_OK; }
    const char *target = arg_val(c, "--target", NULL);
    const char *build = arg_val(c, "--build", NULL);
    if (!target || !build) { usage_patch_apply(); return EX_USAGE; }
    struct patch_set ps;
    if (patch_load(build, &ps) != 0) return EX_PATCH;
    int rc = patch_apply(target, &ps, c->dry_run);
    patch_set_free(&ps);
    cli_begin("patch-apply");
    cli_field("result", "%s", rc == 0 ? "ok" : "failed");
    cli_end(rc == 0 ? EX_OK : EX_PATCH);
    return rc == 0 ? EX_OK : EX_PATCH;
}

static int cmd_patch_gen(struct cli *c)
{
    if (c->help) { usage_patch_gen(); return EX_OK; }
    const char *old = arg_val(c, "--old", NULL);
    const char *nw = arg_val(c, "--new", NULL);
    const char *build = arg_val(c, "--build", NULL);
    const char *out = arg_val(c, "--out", NULL);
    const char *product = arg_val(c, "--product", "unknown");
    if (!old || !nw || !build || !out) {
        usage_patch_gen();
        return EX_USAGE;
    }
    return patch_gen(old, nw, build, product, out) == 0 ? EX_OK : EX_PATCH;
}

static int cmd_patch_list(struct cli *c)
{
    if (c->help) { usage_patch_list(); return EX_OK; }
    (void)c;
    for (size_t i = 0; i < chip_db_count(); i++) {
        const struct chip_db_entry *e = chip_db_at(i);
        printf("%-6s cpid=0x%-4x exploit=%s sep=%s\n", e->soc, e->cpid,
               exploit_class_name(e->cls), sep_state_name(e->sep));
    }
    return EX_OK;
}

static int cmd_devices(struct cli *c)
{
    if (c->help) { usage_devices(); return EX_OK; }
    (void)c;
    char **u = NULL;
    size_t n = 0;
    if (device_list(&u, &n) != 0) return EX_DEVICE;
    cli_begin("devices");
    for (size_t i = 0; i < n; i++) {
        struct device_info di;
        if (device_info_get(u[i], &di) == EX_OK)
            cli_field(di.udid, "%s %s iOS%u", di.product_type, di.hw_model, di.ios_major);
        else
            cli_field(u[i], "unreachable");
        free(u[i]);
    }
    free(u);
    cli_end(EX_OK);
    return EX_OK;
}

int main(int argc, char **argv)
{
    config_load();

    struct cli c;
    int r = cli_parse(argc, argv, &c);
    if (r < 0) return EX_INTERNAL;

    log_set_level(c.verbose ? L_DEBUG : L_INFO);
    log_set_json(c.json);

    if (c.rest_argc == 0) {
        cli_usage("tr4mpass",
            "<preflight|bypass|rollback|verify-activation|patch-apply|patch-gen|"
            "patch-list|devices|health|setup|report|config|version> [options]");
        cli_end(c.help ? EX_OK : EX_USAGE);
        return c.help ? EX_OK : EX_USAGE;
    }

    const char *cmd = c.rest_argv[0];
    c.rest_argv++;
    c.rest_argc--;

    int rc;
    if (!strcmp(cmd, "version") || (!strcmp(cmd, "--version") || !strcmp(cmd, "-v"))) {
        if (c.json) {
            cli_begin("version");
            cli_end(EX_OK);
        } else {
            printf("tr4mpass %s\n", TR4MPASS_VERSION);
        }
        return EX_OK;
    }
    else if (!strcmp(cmd, "preflight"))         rc = cmd_preflight(&c);
    else if (!strcmp(cmd, "bypass"))            rc = cmd_bypass(&c);
    else if (!strcmp(cmd, "rollback"))          rc = cmd_rollback(&c);
    else if (!strcmp(cmd, "verify-activation")) rc = cmd_verify(&c);
    else if (!strcmp(cmd, "patch-apply"))       rc = cmd_patch_apply(&c);
    else if (!strcmp(cmd, "patch-gen"))         rc = cmd_patch_gen(&c);
    else if (!strcmp(cmd, "patch-list"))        rc = cmd_patch_list(&c);
    else if (!strcmp(cmd, "devices"))           rc = cmd_devices(&c);
    else if (!strcmp(cmd, "health")) {
        if (c.help) { usage_health(); rc = EX_OK; }
        else rc = health_main(&c);
    }
    else if (!strcmp(cmd, "setup")) {
        if (c.help) { usage_setup(); rc = EX_OK; }
        else rc = setup_main(&c);
    }
    else if (!strcmp(cmd, "report")) {
        if (c.help) { usage_report(); rc = EX_OK; }
        else {
            const char *udid = arg_val(&c, "--udid", NULL);
            const char *out = arg_val(&c, "--out", "report.md");
            const char *lg = arg_val(&c, "--log", NULL);
            rc = udid ? report_main(udid, lg, out) : (usage_report(), EX_USAGE);
        }
    }
    else if (!strcmp(cmd, "config")) {
        if (c.help) { usage_config(); rc = EX_OK; }
        else if (c.rest_argc >= 3 && !strcmp(c.rest_argv[0], "set"))
            rc = config_set(c.rest_argv[1], c.rest_argv[2]) == 0 ? EX_OK : EX_INTERNAL;
        else { config_dump(); rc = EX_OK; }
    }
    else {
        fprintf(stderr, "unknown command: %s\n", cmd);
        rc = EX_USAGE;
    }

    cli_end(rc);
    return rc;
}
