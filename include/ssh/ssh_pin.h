#ifndef SSH_PIN_H
#define SSH_PIN_H
#include <libssh2.h>
int ssh_verify_hostkey(LIBSSH2_SESSION *sess, const char *pinned_hex);
int ssh_forward_port(void);
#endif
