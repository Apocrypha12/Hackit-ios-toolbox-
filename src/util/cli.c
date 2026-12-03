#include "util/cli.h"
#include "util/json.h"
#include "util/log.h"
#include "util/redact.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct cli *g_cli;
static char **g_rest_base;      /* pre-shift; free() must see this */

int cli_parse(int argc, char **argv, struct cli *c)
{
    memset(c, 0, sizeof(*c));
    g_cli = c;
    c->rest_argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!c->rest_argv) return -1;
    g_rest_base = c->rest_argv;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if      (!strcmp(a, "--json"))    c->json = true;
        else if (!strcmp(a, "--reveal"))  c->reveal = true;
        else if (!strcmp(a, "--dry-run")) c->dry_run = true;
        else if (!strcmp(a, "--verbose")) c->verbose = true;
        else if (!strcmp(a, "--yes"))     c->yes = true;
        else if (!strcmp(a, "--help") || !strcmp(a, "-h")) c->help = true;
        else c->rest_argv[c->rest_argc++] = argv[i];
    }
    if (!c->reveal) redact_init();
    return 0;
}

void cli_usage(const char *tool, const char *synopsis)
{
    fprintf(stderr,
        "usage: %s %s\n"
        "  --json     machine-readable output\n"
        "  --reveal   do not redact secrets\n"
        "  --dry-run  verify, write nothing\n"
        "  --verbose  debug logging\n"
        "  --yes      skip prompts\n", tool, synopsis);
}

void cli_begin(const char *tool)
{
    if (g_cli && g_cli->json) {
        json_init(tool);
        json_field("version", "%s", TR4MPASS_VERSION);
    }
    else log_info("%s (v%s)", tool, TR4MPASS_VERSION);
}

void cli_field(const char *k, const char *fmt, ...)
{
    char val[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(val, sizeof(val), fmt, ap);
    va_end(ap);

    if (g_cli && g_cli->json) json_field(k, "%s", val);
    else log_info("%s: %s", k, (g_cli && g_cli->reveal) ? val : redact(val));
}

void cli_plist(const char *k, plist_t v)
{
    if (g_cli && g_cli->json) json_plist(k, v);
}

void cli_end(int rc)
{
    if (g_cli && g_cli->json) {
        json_field("rc", "%d", rc);
        json_emit();
    }
    free(g_rest_base);
    g_rest_base = NULL;
    g_cli = NULL;
}
