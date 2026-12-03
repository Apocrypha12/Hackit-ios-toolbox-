#ifndef TRUST_NONCE_H
#define TRUST_NONCE_H

#include <libirecovery.h>
#include <stdint.h>
#include <stddef.h>

#define NONCE_MAX 32

/* apnonce must be pinned before TSS or the ticket is worthless. On A7-A11 the
 * bootrom accepts an apnonce override in DFU; read it back and prove the write
 * landed before signing anything. */
int nonce_read(irecv_client_t c, uint8_t *out, size_t *len);
int nonce_pin(irecv_client_t c, const uint8_t *nonce, size_t len);
int nonce_generate(uint8_t *out, size_t *len);
int nonce_equal(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen);

#endif
