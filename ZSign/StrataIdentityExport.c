#include "StrataIdentityExport.h"
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <string.h>

int StrataRewrapIdentity(const unsigned char *input, size_t size,
                         const char *sourcePassword, const char *newPassword,
                         unsigned char **output) {
    if (!output) return 0;
    *output = NULL;
    if (!input || !size || size > 16U*1024U*1024U || !sourcePassword || !newPassword
        || strlen(newPassword) < 12 || strlen(newPassword) > 1024) return 0;
    // A legacy provider may be needed to READ an older installer's identity.
    // Output encryption never falls back. Keep other callers' provider references intact.
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_try_load(NULL, "legacy", 1);
    OSSL_PROVIDER *standard = OSSL_PROVIDER_load(NULL, "default");
    const unsigned char *cursor = input;
    PKCS12 *old = d2i_PKCS12(NULL, &cursor, (long)size), *backup = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *chain = NULL;
    int length = 0;
    if (!standard || !old || cursor != input + size || !PKCS12_mac_present(old) ||
        PKCS12_parse(old, sourcePassword, &key, &cert, &chain) != 1 ||
        !key || !cert || X509_check_private_key(cert, key) != 1) goto cleanup;
    // An active signer has one leaf identity. Do not disclose unrelated leaf certificates.
    for (int i = 0; i < sk_X509_num(chain); ++i)
        if (!X509_check_ca(sk_X509_value(chain, i))) goto cleanup;
    const int iterations = 150000;
    backup = PKCS12_create(newPassword, "Strata Signing Identity", key, cert, chain,
                           NID_aes_256_cbc, NID_aes_256_cbc, iterations, -1, 0);
    if (!backup || !PKCS12_set_mac(backup, newPassword, -1, NULL, 16, iterations, EVP_sha256())) goto cleanup;
    length = i2d_PKCS12(backup, output);
    if (length <= 0) { OPENSSL_free(*output); *output = NULL; length = 0; }
cleanup:
    PKCS12_free(backup); sk_X509_pop_free(chain, X509_free); X509_free(cert);
    EVP_PKEY_free(key); PKCS12_free(old);
    if (legacy) OSSL_PROVIDER_unload(legacy);
    if (standard) OSSL_PROVIDER_unload(standard);
    ERR_clear_error();
    return length;
}
