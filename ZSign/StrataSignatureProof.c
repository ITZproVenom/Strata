#include "StrataSignatureProof.h"

#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

// Fixed-size limits for this local device reader. Every offset/length is
// checked against its immediate enclosing buffer before dereferencing.
#define MAX_MACHO_SIZE (1024u * 1024u * 1024u)
#define MAX_SIGNATURE_SIZE (32u * 1024u * 1024u)
#define MAX_ENTITLEMENTS_SIZE (1024u * 1024u)
#define MAX_CMS_SIZE (4u * 1024u * 1024u)
#define MAX_SLOTS 128u
#define MAX_SLICES 16u

typedef struct { const uint8_t *bytes; size_t length; } Span;
typedef struct { uint32_t slot; size_t offset, length; } Slot;

static uint32_t u32be(const uint8_t *b) {
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}
static uint32_t u32le(const uint8_t *b) {
    return (uint32_t)b[3] << 24 | (uint32_t)b[2] << 16 | (uint32_t)b[1] << 8 | b[0];
}
static uint64_t u64be(const uint8_t *b) {
    return (uint64_t)u32be(b) << 32 | u32be(b + 4);
}
static uint64_t u64le(const uint8_t *b) {
    return (uint64_t)u32le(b + 4) << 32 | u32le(b);
}
static int inside(size_t offset, size_t length, size_t total) {
    return offset <= total && length <= total - offset;
}
static int same(Span a, Span b) {
    return a.length == b.length && a.length && CRYPTO_memcmp(a.bytes, b.bytes, a.length) == 0;
}
static int zeros(Span a) {
    for (size_t i = 0; i < a.length; i++) if (a.bytes[i]) return 0;
    return 1;
}

static int verifyHash(const EVP_MD *md, size_t digestBytes, Span data, const uint8_t *expected) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    return EVP_Digest(data.bytes, data.length, digest, &length, md, NULL) == 1 &&
           length >= digestBytes && CRYPTO_memcmp(digest, expected, digestBytes) == 0;
}

// Verify the primary CodeDirectory and its bound pages+entitlement special
// slots. Nonstandard scatter/encrypted modes are unsupported, not guesses.
static int verifyDirectory(Span image, Span cd, Span xml, Span der) {
    if (cd.length < 44 || u32be(cd.bytes) != 0xfade0c02u || u32be(cd.bytes + 4) != cd.length) return 0;
    const uint8_t *p = cd.bytes;
    uint32_t version = u32be(p + 8), flags = u32be(p + 12);
    if (version < 0x20001u || version > 0x20600u || (flags & 2u)) return 0; // ad hoc
    size_t header = version >= 0x20600u ? 108 : version >= 0x20500u ? 96 :
                    version >= 0x20400u ? 88 : version >= 0x20300u ? 64 :
                    version >= 0x20200u ? 52 : version >= 0x20100u ? 48 : 44;
    if (cd.length < header || (version >= 0x20100u && u32be(p + 44))) return 0;
    if (version >= 0x20500u && u32be(p + 92)) return 0; // pre-encrypted hashes
    // Linkage data is not used to find the signer; unsupported linkages fail closed.
    if (version >= 0x20600u && (u32be(p + 100) || u32be(p + 104))) return 0;
    uint64_t codeLimit = u32be(p + 32);
    if (!codeLimit && version >= 0x20300u) codeLimit = u64be(p + 56);
    if (codeLimit != image.length || !codeLimit) return 0;
    size_t hashOffset = u32be(p + 16), identifierOffset = u32be(p + 20);
    size_t specialCount = u32be(p + 24), pageCount = u32be(p + 28);
    size_t hashSize = p[36], pagePower = p[39];
    const EVP_MD *md;
    switch (p[37]) {
        case 1: if (hashSize != 20) return 0; md = EVP_sha1(); break;
        case 2: if (hashSize != 32) return 0; md = EVP_sha256(); break;
        case 3: if (hashSize != 20) return 0; md = EVP_sha256(); break;
        case 4: if (hashSize != 48) return 0; md = EVP_sha384(); break;
        default: return 0;
    }
    if (pagePower > 20 || specialCount < 5 || specialCount > MAX_SLOTS ||
        specialCount > hashOffset / hashSize || !inside(hashOffset, 0, cd.length) ||
        pageCount > (cd.length - hashOffset) / hashSize) return 0;
    size_t specialStart = hashOffset - specialCount * hashSize;
    if (specialStart < header || identifierOffset < header || identifierOffset >= specialStart ||
        !memchr(p + identifierOffset, 0, specialStart - identifierOffset)) return 0;
    size_t pageSize = pagePower ? ((size_t)1 << pagePower) : image.length;
    if (pageCount != 1 + (image.length - 1) / pageSize) return 0;
    if (!verifyHash(md, hashSize, xml, p + hashOffset - 5 * hashSize)) return 0;
    if (der.length) {
        if (specialCount < 7 || !verifyHash(md, hashSize, der, p + hashOffset - 7 * hashSize)) return 0;
    } else if (specialCount >= 7 && !zeros((Span){p + hashOffset - 7 * hashSize, hashSize})) return 0;
    for (size_t i = 0, offset = 0; i < pageCount; i++, offset += pageSize) {
        size_t length = image.length - offset;
        if (length > pageSize) length = pageSize;
        if (!verifyHash(md, hashSize, (Span){image.bytes + offset, length}, p + hashOffset + i * hashSize)) return 0;
    }
    return 1;
}

// Identity proof, not PKI trust: the actual installed copy is already subject
// to iOS signature/provisioning checks. Only chain trust is skipped here;
// cryptographic signature, signed attributes, and detached content are checked.
static int cmsLeaf(Span cmsBytes, Span cd, uint8_t **cert, size_t *certLen) {
    if (!cmsBytes.length || cmsBytes.length > MAX_CMS_SIZE || cd.length > INT_MAX) return 0;
    const unsigned char *cursor = cmsBytes.bytes;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &cursor, (long)cmsBytes.length);
    BIO *in = NULL, *out = NULL;
    STACK_OF(X509) *certificates = NULL;
    uint8_t *result = NULL;
    size_t resultLength = 0;
    int ok = 0;
    if (!cms || cursor != cmsBytes.bytes + cmsBytes.length ||
        OBJ_obj2nid(CMS_get0_type(cms)) != NID_pkcs7_signed || CMS_is_detached(cms) != 1) goto done;
    STACK_OF(CMS_SignerInfo) *infos = CMS_get0_SignerInfos(cms);
    if (!infos || sk_CMS_SignerInfo_num(infos) != 1) goto done;
    CMS_SignerInfo *signer = sk_CMS_SignerInfo_value(infos, 0);
    certificates = CMS_get1_certs(cms);
    X509 *leaf = NULL;
    if (!certificates || sk_X509_num(certificates) < 1 || sk_X509_num(certificates) > 64) goto done;
    for (int i = 0; i < sk_X509_num(certificates); i++) {
        X509 *candidate = sk_X509_value(certificates, i);
        if (CMS_SignerInfo_cert_cmp(signer, candidate) == 0) {
            if (leaf) goto done; // even a duplicate is ambiguous
            leaf = candidate;
        }
    }
    if (!leaf) goto done;
    // Resolve this exact signer before verification. Never accept an arbitrary
    // certificate from the envelope as proof of who signed it.
    CMS_SignerInfo_set1_signer_cert(signer, leaf);
    in = BIO_new_mem_buf(cd.bytes, (int)cd.length);
    out = BIO_new(BIO_s_null());
    if (!in || !out || CMS_verify(cms, NULL, NULL, in, out, CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1) goto done;
    int length = i2d_X509(leaf, NULL);
    if (length <= 0 || length > (int)MAX_CMS_SIZE) goto done;
    resultLength = (size_t)length;
    result = malloc(resultLength);
    if (!result) goto done;
    unsigned char *dest = result;
    if (i2d_X509(leaf, &dest) != length || dest != result + resultLength) goto done;
    *cert = result;
    *certLen = resultLength;
    result = NULL;
    ok = 1;
done:
    free(result);
    if (certificates) sk_X509_pop_free(certificates, X509_free);
    BIO_free(in);
    BIO_free(out);
    CMS_ContentInfo_free(cms);
    return ok;
}

static int thinIdentity(Span macho, uint8_t **cert, size_t *certLen, Span *entitlements) {
    // iOS device executables use little-endian arm64 Mach-O (including arm64e).
    if (macho.length < 32 || u32le(macho.bytes) != 0xfeedfacfu ||
        u32le(macho.bytes + 4) != 0x0100000cu || u32le(macho.bytes + 12) != 2u) return 0;
    uint32_t commandCount = u32le(macho.bytes + 16), commandsLength = u32le(macho.bytes + 20);
    if (!commandCount || commandCount > 16384 || !inside(32, commandsLength, macho.length)) return 0;
    size_t end = 32 + (size_t)commandsLength;
    size_t sigOffset = 0, sigLength = 0, cursor = 32;
    for (uint32_t i = 0; i < commandCount; i++) {
        if (!inside(cursor, 8, end)) return 0;
        uint32_t cmd = u32le(macho.bytes + cursor), len = u32le(macho.bytes + cursor + 4);
        if (len < 8 || (len % 8) || !inside(cursor, len, end)) return 0;
        if (cmd == 0x1du) {
            if (len != 16 || sigOffset) return 0;
            sigOffset = u32le(macho.bytes + cursor + 8);
            sigLength = u32le(macho.bytes + cursor + 12);
            if (sigOffset < end || sigLength < 12 || sigLength > MAX_SIGNATURE_SIZE ||
                !inside(sigOffset, sigLength, macho.length)) return 0;
        }
        cursor += len;
    }
    if (!sigOffset || cursor != end) return 0;
    // Some packers retain zero alignment padding after the signature; nonzero
    // trailing bytes outside the signature reservation are not admitted.
    size_t tail = macho.length - sigOffset - sigLength;
    if (tail > 16384 || !zeros((Span){macho.bytes + sigOffset + sigLength, tail})) return 0;
    const uint8_t *super = macho.bytes + sigOffset;
    if (u32be(super) != 0xfade0cc0u) return 0;
    size_t total = u32be(super + 4), count = u32be(super + 8);
    if (total < 12 || total > sigLength || !count || count > MAX_SLOTS ||
        !inside(12, count * 8, total)) return 0;
    Slot slots[MAX_SLOTS];
    Span cd = {0}, cms = {0}, xml = {0}, der = {0};
    for (size_t i = 0; i < count; i++) {
        const uint8_t *index = super + 12 + i * 8;
        uint32_t slot = u32be(index), offset = u32be(index + 4);
        if (offset < 12 + count * 8 || !inside(offset, 8, total)) return 0;
        const uint8_t *blob = super + offset;
        uint32_t magic = u32be(blob), length = u32be(blob + 4);
        if (length < 8 || !inside(offset, length, total)) return 0;
        for (size_t j = 0; j < i; j++) {
            if (slots[j].slot == slot ||
                (offset < slots[j].offset + slots[j].length && slots[j].offset < (size_t)offset + length)) return 0;
        }
        slots[i] = (Slot){slot, offset, length};
        switch (slot) {
            case 0: if (magic != 0xfade0c02u) return 0; cd = (Span){blob,length}; break;
            case 5: if (magic != 0xfade7171u || length <= 8 || length > MAX_ENTITLEMENTS_SIZE) return 0; xml = (Span){blob,length}; break;
            case 7: if (magic != 0xfade7172u || length <= 8 || length > MAX_ENTITLEMENTS_SIZE) return 0; der = (Span){blob,length}; break;
            case 0x10000u: if (magic != 0xfade0b01u || length <= 8) return 0; cms = (Span){blob+8,length-8}; break;
            default: break;
        }
    }
    if (!cd.length || !cms.length || !xml.length ||
        !verifyDirectory((Span){macho.bytes,sigOffset}, cd, xml, der) ||
        memchr(xml.bytes + 8, 0, xml.length - 8) || !cmsLeaf(cms, cd, cert, certLen)) return 0;
    *entitlements = (Span){xml.bytes+8,xml.length-8};
    return 1;
}

int StrataCopyVerifiedMachOIdentity(const uint8_t *bytes, size_t count,
                                   uint8_t **cert, size_t *certLen,
                                   uint8_t **xml, size_t *xmlLen) {
    if (!cert || !certLen || !xml || !xmlLen) return 0;
    *cert = NULL; *certLen = 0; *xml = NULL; *xmlLen = 0;
    if (!bytes || count < 32 || count > MAX_MACHO_SIZE) return 0;
    size_t slices = 1;
    Span images[MAX_SLICES];
    uint32_t magic = u32be(bytes);
    if (magic == 0xcafebabeu || magic == 0xcafebabfu || magic == 0xbebafecau || magic == 0xbfbafecau) {
        int big = magic == 0xcafebabeu || magic == 0xcafebabfu;
        int wide = magic == 0xcafebabfu || magic == 0xbfbafecau;
        uint32_t (*load32)(const uint8_t *) = big ? u32be : u32le;
        uint64_t (*load64)(const uint8_t *) = big ? u64be : u64le;
        size_t width = wide ? 32 : 20;
        slices = load32(bytes + 4);
        if (!slices || slices > MAX_SLICES || !inside(8, slices * width, count)) return 0;
        size_t tableEnd = 8 + slices * width;
        uint32_t subtypes[MAX_SLICES];
        for (size_t i = 0; i < slices; i++) {
            const uint8_t *arch = bytes + 8 + width * i;
            uint32_t cpu = load32(arch), subtype = load32(arch + 4);
            uint64_t offset = wide ? load64(arch + 8) : load32(arch + 8);
            uint64_t length = wide ? load64(arch + 16) : load32(arch + 12);
            uint32_t align = load32(arch + (wide ? 24 : 16));
            if (cpu != 0x0100000cu || offset < tableEnd || offset > count || length > count ||
                length < 32 || !inside((size_t)offset,(size_t)length,count) ||
                align > 30 || offset % ((uint64_t)1 << align) || (wide && load32(arch + 28))) return 0;
            Span image = {bytes + (size_t)offset,(size_t)length};
            if (u32le(image.bytes + 4) != cpu || u32le(image.bytes + 8) != subtype) return 0;
            for (size_t j = 0; j < i; j++) {
                if (subtypes[j] == subtype ||
                    (image.bytes < images[j].bytes + images[j].length &&
                     images[j].bytes < image.bytes + image.length)) return 0;
            }
            subtypes[i] = subtype; images[i] = image;
        }
    } else images[0] = (Span){bytes,count};

    uint8_t *first = NULL;
    size_t firstLength = 0;
    Span firstXML = {0};
    for (size_t i = 0; i < slices; i++) {
        uint8_t *current = NULL;
        size_t currentLength = 0;
        Span currentXML = {0};
        if (!thinIdentity(images[i], &current, &currentLength, &currentXML)) { free(first); free(current); return 0; }
        if (i == 0) {
            first = current; firstLength = currentLength; firstXML = currentXML;
        } else {
            int match = same((Span){first,firstLength}, (Span){current,currentLength}) && same(firstXML,currentXML);
            free(current);
            if (!match) { free(first); return 0; }
        }
    }
    uint8_t *xmlCopy = malloc(firstXML.length);
    if (!xmlCopy) { free(first); return 0; }
    memcpy(xmlCopy, firstXML.bytes, firstXML.length);
    *cert = first; *certLen = firstLength; *xml = xmlCopy; *xmlLen = firstXML.length;
    return 1;
}
