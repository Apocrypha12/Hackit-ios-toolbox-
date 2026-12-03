#ifndef NONCE_H
#define NONCE_H

#include <libimobiledevice/libimobiledevice.h>
#include <libideviceactivation.h>
#include <plist/plist.h>
#include <stdint.h>
#include <stddef.h>

struct act_session {
    plist_t  session_info;   /* CollectionBlob + HandshakeRequestMessage */
    uint8_t *nonce;
    size_t   nonce_len;
    uint8_t *handshake_raw;  /* Apple's response, untouched bytes */
    size_t   handshake_len;
};

#include <libimobiledevice/mobileactivation.h>

int  act_session_open(mobileactivation_client_t c, struct act_session *s);
int  act_session_handshake(struct act_session *s, const char *ca_bundle);
int  act_build_activation_info(struct act_session *s, plist_t *out);
void act_session_close(struct act_session *s);

#endif
