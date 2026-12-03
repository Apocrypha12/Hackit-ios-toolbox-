#ifdef TEST_MODE
#include "test_framework.h"
#include "activation/signer.h"
#include "activation/record.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *write_temp_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) return NULL;
    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen_init(ctx) != 1
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) != 1
        || EVP_PKEY_keygen(ctx, &key) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);

    char *path = strdup("/tmp/tr4mpass-signer-XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) { EVP_PKEY_free(key); free(path); return NULL; }
    FILE *f = fdopen(fd, "w");
    PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    EVP_PKEY_free(key);
    return path;
}

void run_signer_tests(void)
{
    char *key_path = write_temp_key();
    ASSERT(key_path != NULL);

    ASSERT_EQ(signer_available(), 0);
    ASSERT_EQ(signer_load(key_path), 0);
    ASSERT_EQ(signer_available(), 1);
    ASSERT_STREQ(signer_origin(), "self-signed");

    plist_t rec = plist_new_dict();
    plist_dict_set_item(rec, "AccountToken", plist_new_data("tok", 3));
    plist_dict_set_item(rec, "DeviceCertificate", plist_new_data("cert", 4));
    ASSERT_EQ(signer_sign(rec), 0);

    plist_t sig = plist_dict_get_item(rec, "AccountTokenSignature");
    ASSERT(sig != NULL);
    uint64_t n = 0;
    if (sig) { char *d = NULL; plist_get_data_val(sig, &d, &n); free(d); }
    ASSERT(n > 0);

    /* Empty input must not produce a signature. */
    plist_t rec2 = plist_new_dict();
    plist_dict_set_item(rec2, "AccountToken", plist_new_data("", 0));
    signer_sign(rec2);
    ASSERT(plist_dict_get_item(rec2, "AccountTokenSignature") == NULL);

    plist_free(rec);
    plist_free(rec2);
    unlink(key_path);
    free(key_path);
}

#else
#include <stdio.h>
void run_signer_tests(void) { printf("  (skipped: requires mock build, run `make test-mocks`)\n"); }
#endif
