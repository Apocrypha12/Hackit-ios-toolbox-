#ifndef SIGNER_H
#define SIGNER_H

#include <plist/plist.h>

/* Apple's records are signed by Apple. Ours are self-signed from
 * TR4MPASS_SIGNING_KEY — only a patched daemon accepts them, and
 * record_verify() must say so rather than reporting "valid". */
int  signer_load(const char *pem_path);
int  signer_available(void);
const char *signer_origin(void);
int  signer_sign(plist_t record);
int  signer_ecdsa_sign(const char *pem_path, const unsigned char *data, size_t len,
                       unsigned char **sig_out, size_t *sig_len);

#endif
