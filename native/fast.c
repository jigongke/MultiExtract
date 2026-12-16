// Windows x64 SSE accelerator. Each CTR range starts on an 8-byte boundary.
// Dispatch BLAKE3 via the upstream runtime CPU feature check.
#include <stdint.h>
#include <string.h>
#include "vendor/blake3.h"
#include "vendor/blowfish.inc"

#define API __declspec(dllexport)
API int mac_size(void) { return sizeof(blake3_hasher); }
API void mac_start(blake3_hasher *state, const uint8_t *key) { blake3_hasher_init_keyed(state, key); }
API void mac_feed(blake3_hasher *state, const uint8_t *data, int offset, int count) {
    blake3_hasher_update(state, data + offset, (size_t)count);
}
API void mac_finish(blake3_hasher *state, uint8_t *tag) { blake3_hasher_finalize(state, tag, 32); }

API int bf_size(void) { return sizeof(BF_KEY); }
API void bf_init_key(BF_KEY *schedule, const uint8_t *key, int size) { BF_set_key(schedule, size, key); }

// Independent counters let the CPU overlap table lookups across four blocks.
static inline uint64_t stream_word(const BF_KEY *k, uint64_t counter) {
    BF_LONG pair[2] = {counter >> 32, (uint32_t)counter};
    BF_encrypt(pair, k);
    return __builtin_bswap64(((uint64_t)pair[0] << 32) | pair[1]);
}
API void bf_xor(const BF_KEY *k, const uint8_t *iv, uint8_t *data, int start, int size, int64_t offset) {
    uint64_t base;
    memcpy(&base, iv, sizeof(base));
    uint64_t counter = __builtin_bswap64(base) + (uint64_t)offset / 8;
    data += start;
    while (size >= 32) {
        uint64_t values[4];
        memcpy(values, data, 32);
        values[0] ^= stream_word(k, counter);
        values[1] ^= stream_word(k, counter + 1);
        values[2] ^= stream_word(k, counter + 2);
        values[3] ^= stream_word(k, counter + 3);
        memcpy(data, values, 32);
        counter += 4;
        data += 32;
        size -= 32;
    }
    while (size > 0) {
        uint64_t block = stream_word(k, counter++);
        int n = size > 8 ? 8 : size;
        for (int i = 0; i < n; ++i)
            data[i] ^= (uint8_t)(block >> (8 * i));
        size -= n;
        data += n;
    }
}
