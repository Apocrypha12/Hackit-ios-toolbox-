#ifndef SSH_H
#define SSH_H

#include <libssh2.h>
#include <stddef.h>

struct ssh_conn {
    int sock;
    LIBSSH2_SESSION *sess;
    LIBSSH2_CHANNEL *chan;
};

int  ssh_open(struct ssh_conn *c, int port, const char *user,
              const char *pass, const char *pinned_hex);
int  ssh_exec(struct ssh_conn *c, const char *cmd, char *out, size_t n);
int  ssh_upload(struct ssh_conn *c, const char *local, const char *remote);
int  ssh_wait(struct ssh_conn *c, int port, int timeout_s);
void ssh_close(struct ssh_conn *c);

#endif
