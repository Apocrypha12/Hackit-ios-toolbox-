#include "ssh/ssh.h"
#include "ssh/ssh_pin.h"
#include "util/log.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RAMDISK_USER "root"
#define RAMDISK_PASS "alpine"

static int dial(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)port),
    };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    return fd;
}

int ssh_open(struct ssh_conn *c, int port, const char *user,
             const char *pass, const char *pinned_hex)
{
    memset(c, 0, sizeof(*c));
    c->sock = dial(port);
    if (c->sock < 0) { log_error("ssh: connect 127.0.0.1:%d failed", port); return -1; }

    if (libssh2_init(0) != 0) { ssh_close(c); return -1; }
    c->sess = libssh2_session_init();
    if (!c->sess) { ssh_close(c); return -1; }
    libssh2_session_set_blocking(c->sess, 1);

    if (libssh2_session_handshake(c->sess, c->sock) != 0) {
        log_error("ssh: handshake failed");
        ssh_close(c);
        return -1;
    }
    if (ssh_verify_hostkey(c->sess, pinned_hex) != 0) { ssh_close(c); return -1; }

    if (libssh2_userauth_password(c->sess, user ? user : RAMDISK_USER,
                                  pass ? pass : RAMDISK_PASS) != 0) {
        log_error("ssh: auth failed");
        ssh_close(c);
        return -1;
    }
    return 0;
}

int ssh_exec(struct ssh_conn *c, const char *cmd, char *out, size_t n)
{
    c->chan = libssh2_channel_open_session(c->sess);
    if (!c->chan) { log_error("ssh: channel open failed"); return -1; }
    if (libssh2_channel_exec(c->chan, cmd) != 0) {
        libssh2_channel_free(c->chan);
        c->chan = NULL;
        return -1;
    }
    size_t used = 0;
    char buf[1024];
    ssize_t got;
    while ((got = libssh2_channel_read(c->chan, buf, sizeof(buf) - 1)) > 0) {
        buf[got] = 0;
        log_debug("ssh> %s", buf);
        if (out && used + (size_t)got < n) {
            memcpy(out + used, buf, (size_t)got);
            used += (size_t)got;
        }
    }
    if (out && n) out[used < n ? used : n - 1] = 0;

    int rc = libssh2_channel_get_exit_status(c->chan);
    libssh2_channel_free(c->chan);
    c->chan = NULL;
    return rc;
}

int ssh_upload(struct ssh_conn *c, const char *local, const char *remote)
{
    FILE *f = fopen(local, "rb");
    if (!f) { log_error("ssh: cannot open %s", local); return -1; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); rewind(f);

    char *data = malloc((size_t)sz);
    if (!data || fread(data, 1, (size_t)sz, f) != (size_t)sz) { free(data); fclose(f); return -1; }
    fclose(f);

    c->chan = libssh2_scp_send(c->sess, remote, 0644, (size_t)sz);
    if (!c->chan) { free(data); return -1; }
    size_t sent = 0;
    while (sent < (size_t)sz) {
        ssize_t w = libssh2_channel_write(c->chan, data + sent, (size_t)sz - sent);
        if (w <= 0) { free(data); libssh2_channel_free(c->chan); c->chan = NULL; return -1; }
        sent += (size_t)w;
    }
    free(data);
    libssh2_channel_free(c->chan);
    c->chan = NULL;
    return 0;
}

int ssh_wait(struct ssh_conn *c, int port, int timeout_s)
{
    for (int i = 0; i < timeout_s * 2; i++) {
        struct ssh_conn probe;
        if (ssh_open(&probe, port, NULL, NULL, NULL) == 0) {
            *c = probe;
            return 0;
        }
        usleep(500000);
    }
    return -1;
}

void ssh_close(struct ssh_conn *c)
{
    if (c->chan) libssh2_channel_free(c->chan);
    if (c->sess) { libssh2_session_disconnect(c->sess, "bye"); libssh2_session_free(c->sess); }
    if (c->sock > 0) close(c->sock);
    libssh2_exit();
    memset(c, 0, sizeof(*c));
}
