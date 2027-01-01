#ifndef STRATA_IDENTITY_EXPORT_H
#define STRATA_IDENTITY_EXPORT_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
// In-memory OpenSSL PKCS#12 rewrap. Returns DER length, 0 on failure.
// Caller uses OPENSSL_free on *output. No files, logging or key generation.
int StrataRewrapIdentity(const unsigned char *input, size_t size,
                         const char *sourcePassword, const char *newPassword,
                         unsigned char **output);
#ifdef __cplusplus
}
#endif
#endif
