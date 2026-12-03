#include "trust/img4.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *find_tool(void)
{
    static const char *c[] = { "img4", "img4tool", "pzb" };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", c[i]);
        if (system(cmd) == 0) return c[i];
    }
    return NULL;
}

int img4_available(char *msg, size_t n)
{
    if (find_tool()) return 0;
    snprintf(msg, n, "no img4/img4tool/pzb on PATH; install img4tool");
    return -1;
}

int img4_repack(const char *payload, const char *ticket_path, const char *out)
{
    const char *t = find_tool();
    if (!t) { log_error("no img4 tool available"); return -1; }

    char cmd[2048];
    if (!strcmp(t, "img4")) {
        snprintf(cmd, sizeof(cmd), "img4 -i '%s' -m '%s' -o '%s'",
                 payload, ticket_path, out);
    } else if (!strcmp(t, "img4tool")) {
        snprintf(cmd, sizeof(cmd),
                 "img4tool -c '%s' -p '%s' -m '%s'", out, payload, ticket_path);
    } else {
        snprintf(cmd, sizeof(cmd), "pzb -x -i '%s' -o '%s'", payload, out);
        log_warn("pzb has no manifest merge; ticket not embedded");
    }
    int rc = system(cmd);
    if (rc != 0) { log_error("repack failed: %s", cmd); return -1; }
    return 0;
}

int img4_strip(const char *in, const char *out)
{
    const char *t = find_tool();
    if (!t) return -1;
    char cmd[1024];
    if (!strcmp(t, "img4"))
        snprintf(cmd, sizeof(cmd), "img4 -i '%s' -o '%s'", in, out);
    else
        snprintf(cmd, sizeof(cmd), "img4tool -e -o '%s' '%s'", out, in);
    return system(cmd) == 0 ? 0 : -1;
}
