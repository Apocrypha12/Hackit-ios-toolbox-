#include "trust/bootargs.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOOTARGS_MAX 512

static int append_arg(char *out, size_t n, const char *tok)
{
    size_t used = strlen(out);
    if (used && out[used - 1] != ' ') {
        if (used + 1 >= n) return -1;
        out[used++] = ' ';
        out[used] = 0;
    }
    if (used + strlen(tok) >= n) return -1;
    strcpy(out + used, tok);
    return 0;
}

int bootargs_build(const struct boot_opts *o, char *out, size_t n)
{
    out[0] = 0;
    if (o->verbose && append_arg(out, n, "-v") != 0) return -1;
    if (o->debug && append_arg(out, n, "debug=0x2014e") != 0) return -1;
    if (o->no_watchdog && append_arg(out, n, "wdt=-1") != 0) return -1;
    if (o->rd && append_arg(out, n, o->rd) != 0) return -1;
    if (o->trustcache_path) {
        if (append_arg(out, n, "-l") != 0) return -1;
        if (append_arg(out, n, o->trustcache_path) != 0) return -1;
    }
    if (o->amfi_off) {
        if (append_arg(out, n, "amfi_get_out_of_my_way=1") != 0) return -1;
        if (append_arg(out, n, "cs_enforcement_disable=1") != 0) return -1;
    }
    return 0;
}

int bootargs_apply(irecv_client_t c, const struct boot_opts *o)
{
    char args[BOOTARGS_MAX];
    if (bootargs_build(o, args, sizeof(args)) != 0) {
        log_error("boot-args too long");
        return -1;
    }
    if (irecv_setenv(c, "boot-args", args) != IRECV_E_SUCCESS) {
        log_error("irecv_setenv boot-args failed");
        return -1;
    }
    if (irecv_saveenv(c) != IRECV_E_SUCCESS) {
        log_error("irecv_saveenv failed");
        return -1;
    }
    log_info("boot-args: %s", args);
    return 0;
}

int bootargs_dump(irecv_client_t c)
{
    char *v = NULL;
    if (irecv_getenv(c, "boot-args", &v) != IRECV_E_SUCCESS) return -1;
    log_info("current boot-args: %s", v ? v : "(unset)");
    free(v);
    return 0;
}
