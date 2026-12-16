// Windows x64. AES-256-CTR for S.S.E. v4, keyed BLAKE3 over metadata and ciphertext.
// Process a whole buffer per interop call. All calls except the last are block-aligned.
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <string.h>
#include "blake3/blake3.h"

#define API __declspec(dllexport)
#define BATCH 65536
typedef struct {
    BCRYPT_ALG_HANDLE aes;
    BCRYPT_KEY_HANDLE key;
    blake3_hasher mac;
    uint64_t hi, lo;
    int partial;
    uint8_t stream[BATCH];
} PackState;

API void pack_free(PackState *s) {
    if (!s) return;
    if (s->key) BCryptDestroyKey(s->key);
    if (s->aes) BCryptCloseAlgorithmProvider(s->aes, 0);
    SecureZeroMemory(s, sizeof(*s));
    free(s);
}

API PackState *pack_init(uint8_t *key, const uint8_t *nonce, const uint8_t *auth,
                         const uint8_t *header, const uint8_t *salt) {
    PackState *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    if (BCryptOpenAlgorithmProvider(&s->aes, BCRYPT_AES_ALGORITHM, NULL, 0) < 0 ||
        BCryptSetProperty(s->aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                          sizeof(BCRYPT_CHAIN_MODE_ECB), 0) < 0 ||
        BCryptGenerateSymmetricKey(s->aes, &s->key, NULL, 0, key, 32, 0) < 0) {
        pack_free(s);
        return NULL;
    }
    memcpy(&s->hi, nonce, 8);
    memcpy(&s->lo, nonce+8, 8);
    s->hi = __builtin_bswap64(s->hi);
    s->lo = __builtin_bswap64(s->lo);
    blake3_hasher_init_keyed(&s->mac, auth);
    blake3_hasher_update(&s->mac, nonce, 16);
    blake3_hasher_update(&s->mac, header, 8);
    blake3_hasher_update(&s->mac, salt, 32);
    return s;
}

API int pack_encrypt(PackState *s, uint8_t *data, int size) {
    if (!s || !data || size <= 0 || s->partial) return 0;
    s->partial = size % 16;
    while (size > 0) {
        ULONG n = size < BATCH ? size : BATCH;
        ULONG padded = (n + 15) & ~15u, written = 0;
        for (ULONG i = 0; i < padded; i += 16) {
            uint64_t block[2] = {__builtin_bswap64(s->hi), __builtin_bswap64(s->lo)};
            memcpy(s->stream+i, block, 16);
            if (++s->lo == 0) ++s->hi;
        }
        // ECB is used only on counters. Payload bytes are XORed with the resulting stream.
        if (BCryptEncrypt(s->key, s->stream, padded, NULL, NULL, 0,
                          s->stream, padded, &written, 0) < 0 || written != padded) return 0;
        for (ULONG i = 0; i < n; ++i) data[i] ^= s->stream[i];
        blake3_hasher_update(&s->mac, data, n);
        data += n;
        size -= n;
    }
    return 1;
}

API void pack_finish(PackState *s, uint8_t *tag) {
    blake3_hasher_finalize(&s->mac, tag, 32);
}
