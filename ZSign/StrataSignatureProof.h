#ifndef STRATA_SIGNATURE_PROOF_H
#define STRATA_SIGNATURE_PROOF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Read-only proof for Strata's own installed Mach-O main executable or extension.
// The caller must establish that this is the exact local installed bundle. This
// is NOT a replacement for OS code-signing trust or validation of foreign apps.
// Both output buffers are malloc-owned. On failure every output is NULL/zero.
typedef int (*StrataVerifiedMachOIdentityCopy)(const uint8_t *, size_t,
                                              uint8_t **, size_t *, uint8_t **, size_t *);
__attribute__((visibility("default")))
int StrataCopyVerifiedMachOIdentity(const uint8_t *bytes, size_t count,
                                  uint8_t **cert, size_t *certLen,
                                  uint8_t **xml, size_t *xmlLen);

#ifdef __cplusplus
}
#endif

#endif
