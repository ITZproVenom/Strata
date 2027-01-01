// The very first OpenSSL operation in this process must be the export itself.
#include "../../ZSign/StrataIdentityExport.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    FILE *file = fopen(argv[1], "rb");
    unsigned char bytes[32768], *archive = NULL;
    if (!file) return 3;
    size_t len = fread(bytes, 1, sizeof bytes, file);
    int overflow = fgetc(file); fclose(file);
    if (overflow != EOF || !len) return 4;
    int size = StrataRewrapIdentity(bytes, len, "fixture-source", "test export password", &archive);
    if ((size > 0) != (atoi(argv[2]) == 1)) return 5;
    OPENSSL_free(archive);
    EVP_MD *digest = EVP_MD_fetch(NULL, "SHA256", NULL);
    int found = digest != NULL; EVP_MD_free(digest);
    return found ? 0 : 6;
}
