#include "activation/record.h"
#include "util/log.h"

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/pem.h>
#include <string.h>

#define RECORD_KEYS_REQUIRED 5

static const char *k_required[] = {
    "AccountToken", "AccountTokenSignature",
    "DeviceCertificate", "DeviceCertificateSignature", "UniqueDeviceCertificate",
};

int record_check_structure(plist_t rec)
{
    int missing = 0;
    for (size_t i = 0; i < RECORD_KEYS_REQUIRED; i++)
        if (!plist_dict_get_item(rec, k_required[i])) {
            log_warn("record missing %s", k_required[i]);
            missing++;
        }
    return missing;
}

static int verify_sig(const char *chain_pem, const char *sig, size_t siglen,
                      const char *payload, size_t paylen, const char *root_pem)
{
    BIO *cb = BIO_new_mem_buf(chain_pem, -1);
    STACK_OF(X509) *chain = sk_X509_new_null();
    X509 *x;
    while ((x = PEM_read_bio_X509(cb, NULL, NULL, NULL))) sk_X509_push(chain, x);
    BIO_free(cb);

    if (sk_X509_num(chain) < 1) { sk_X509_free(chain); return -1; }

    X509_STORE *store = X509_STORE_new();
    BIO *rb = BIO_new_mem_buf(root_pem, -1);
    X509 *root = PEM_read_bio_X509(rb, NULL, NULL, NULL);
    BIO_free(rb);
    if (root) X509_STORE_add_cert(store, root);

    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int ok = -1;
    if (X509_STORE_CTX_init(ctx, store, sk_X509_value(chain, 0), chain) == 1
        && X509_verify_cert(ctx) == 1) {
        EVP_PKEY *pk = X509_get_pubkey(sk_X509_value(chain, 0));
        if (pk) {
            EVP_MD_CTX *md = EVP_MD_CTX_new();
            ok = (EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, pk) == 1
                  && EVP_DigestVerify(md, (const uint8_t *)sig, siglen,
                                      (const uint8_t *)payload, paylen) == 1) ? 0 : -1;
            EVP_MD_CTX_free(md);
            EVP_PKEY_free(pk);
        }
    } else {
        log_warn("chain verify failed: %s",
                 X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
    }

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    if (root) X509_free(root);
    sk_X509_pop_free(chain, X509_free);
    return ok;
}

int record_verify(plist_t rec, const char *root_pem, const char *device_cert_pem)
{
    if (record_check_structure(rec) != 0) return -1;

    plist_t dc  = plist_dict_get_item(rec, "DeviceCertificate");
    plist_t sig = plist_dict_get_item(rec, "DeviceCertificateSignature");
    plist_t udc = plist_dict_get_item(rec, "UniqueDeviceCertificate");
    if (!dc || !sig || !udc) return -1;

    uint64_t dclen = 0, siglen = 0, udclen = 0;
    char *dcd = NULL, *sigd = NULL, *udcd = NULL;
    plist_get_data_val(dc,  &dcd,  &dclen);
    plist_get_data_val(sig, &sigd, &siglen);
    plist_get_data_val(udc, &udcd, &udclen);

    int bound = (device_cert_pem && udclen &&
                 !memcmp(udcd, device_cert_pem, udclen < strlen(device_cert_pem)
                         ? udclen : strlen(device_cert_pem)));
    if (!bound) log_warn("UniqueDeviceCertificate does not match this device");

    int rc = verify_sig(dcd, sigd, (size_t)siglen, dcd, (size_t)dclen, root_pem);
    if (rc == 0) log_info("record: chain valid, signature valid");
    else         log_error("record: signature or chain invalid");

    free(dcd); free(sigd); free(udcd);
    return (rc == 0 && bound) ? 0 : -1;
}
