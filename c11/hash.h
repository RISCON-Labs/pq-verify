/*
 * hash.h — Self-contained FIPS 180-4 (SHA-2) & FIPS 202 (SHA-3 / SHAKE) primitives
 * Zero external dependencies. ISO C11.
 */
#ifndef PQ_VERIFY_HASH_H
#define PQ_VERIFY_HASH_H

#include <stddef.h>
#include <stdint.h>

/* Keccak-f[1600] sponge for SHA-3 and SHAKE */
typedef struct {
    uint64_t s[25];
    size_t rate;
    size_t pos;
    uint8_t pad;
    int finalized;
} keccak_ctx_t;

void keccak_init(keccak_ctx_t *ctx, size_t rate_bytes, uint8_t pad);
void keccak_absorb(keccak_ctx_t *ctx, const uint8_t *in, size_t len);
void keccak_finalize(keccak_ctx_t *ctx);
void keccak_squeeze(keccak_ctx_t *ctx, uint8_t *out, size_t out_len);

void sha3_224(const uint8_t *in, size_t len, uint8_t out[28]);
void sha3_256(const uint8_t *in, size_t len, uint8_t out[32]);
void sha3_384(const uint8_t *in, size_t len, uint8_t out[48]);
void sha3_512(const uint8_t *in, size_t len, uint8_t out[64]);
void shake128(const uint8_t *in, size_t len, uint8_t *out, size_t out_len);
void shake256(const uint8_t *in, size_t len, uint8_t *out, size_t out_len);

/* SHA-256 / SHA-224 */
typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total_bytes;
    size_t out_len;
} sha256_ctx_t;

void sha224_init(sha256_ctx_t *ctx);
void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *in, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t *out);
void sha224_oneshot(const uint8_t *in, size_t len, uint8_t out[28]);
void sha256_oneshot(const uint8_t *in, size_t len, uint8_t out[32]);

/* SHA-512 / SHA-384 / SHA-512/224 / SHA-512/256 */
typedef struct {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t total_lo;
    uint64_t total_hi;
    size_t out_len;
} sha512_ctx_t;

void sha384_init(sha512_ctx_t *ctx);
void sha512_init(sha512_ctx_t *ctx);
void sha512_224_init(sha512_ctx_t *ctx);
void sha512_256_init(sha512_ctx_t *ctx);
void sha512_update(sha512_ctx_t *ctx, const uint8_t *in, size_t len);
void sha512_final(sha512_ctx_t *ctx, uint8_t *out);
void sha384_oneshot(const uint8_t *in, size_t len, uint8_t out[48]);
void sha512_oneshot(const uint8_t *in, size_t len, uint8_t out[64]);
void sha512_224_oneshot(const uint8_t *in, size_t len, uint8_t out[28]);
void sha512_256_oneshot(const uint8_t *in, size_t len, uint8_t out[32]);

/* HMAC & MGF1 for FIPS 205 SLH-DSA-SHA2 */
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);
void hmac_sha512(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[64]);
void mgf1_sha256(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len);
void mgf1_sha512(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len);

/* PreHash DER OID + Digest builder for HashML-DSA (FIPS 204) & HashSLH-DSA (FIPS 205).
 * Writes DER_OID || PH(msg) into out (max 75 bytes) and returns total length, or 0 on unknown hash_alg. */
size_t pqc_prehash_oid_and_digest(const char *hash_alg, const uint8_t *msg, size_t msg_len, uint8_t out[80]);

/* Constant-time helpers with volatile barrier against compiler branch optimization */
static inline uint32_t ct_barrier_u32(uint32_t x) {
    volatile uint32_t v = x;
    return v;
}

static inline int ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    diff = ct_barrier_u32(diff);
    return (int)(1u & ((diff - 1u) >> 31));
}

static inline void ct_cmov(uint8_t *dst, const uint8_t *src, size_t len, uint32_t cond) {
    /* cond must be 0 or 1; if cond == 1, copy src into dst */
    uint8_t mask = (uint8_t)(0u - ct_barrier_u32(cond & 1u));
    for (size_t i = 0; i < len; i++) {
        dst[i] ^= mask & (dst[i] ^ src[i]);
    }
}

#endif /* PQ_VERIFY_HASH_H */
