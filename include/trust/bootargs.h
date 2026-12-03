#ifndef BOOTARGS_H
#define BOOTARGS_H

#include <libirecovery.h>
#include <stdbool.h>
#include <stddef.h>

struct boot_opts {
    bool verbose;        /* -v */
    bool amfi_off;       /* amfi_get_out_of_my_way=1 + cs_enforcement_disable=1 */
    bool no_watchdog;    /* wdt=-1 */
    bool debug;          /* debug=0x2014e */
    const char *rd;      /* rd=md0 for ramdisk */
    const char *trustcache_path;  /* -l <path> */
};

int bootargs_build(const struct boot_opts *o, char *out, size_t n);
int bootargs_apply(irecv_client_t c, const struct boot_opts *o);
int bootargs_dump(irecv_client_t c);

#endif
