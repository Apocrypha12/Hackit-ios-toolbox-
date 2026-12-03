#define _POSIX_C_SOURCE 200809L
#include "ssh/ssh_pin.h"
#include "util/log.h"

#include <libssh2.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

int ssh_verify_hostkey(LIBSSH2_SESSION *sess, const char *pinned_hex)
{
    const char *hash = libssh2_hostkey_hash(sess, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (!hash) { log_error("ssh: no host key"); return -1; }

    char hex[65];
    for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", (uint8_t)hash[i]);
    hex[64] = 0;

    if (!pinned_hex) { log_info("ssh: ramdisk key %s (unpinned)", hex); return 0; }
    if (strcmp(hex, pinned_hex)) {
        log_error("ssh: host key mismatch\n  pinned %s\n  got    %s", pinned_hex, hex);
        return -1;
    }
    return 0;
}

int ssh_forward_port(void)
{
    FILE *p = popen("iproxy 0 22 2>/dev/null", "r");
    int port = 0;
    if (p) {
        if (fscanf(p, "%d", &port) != 1) port = 0;
        pclose(p);
    }
    if (!port) log_warn("dynamic forward failed; falling back to 2222");
    return port ? port : 2222;
}
