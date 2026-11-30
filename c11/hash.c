/*
 * hash.c — Self-contained FIPS 180-4 (SHA-2) & FIPS 202 (SHA-3 / SHAKE) implementation
 */
#include "hash.h"
#include <string.h>

static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64u - n));
}

static inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned KECCAK_RHO[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned KECCAK_PI[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

static void keccak_f1600(uint64_t s[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t bc[5];
        for (int i = 0; i < 5; i++) {
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                s[j + i] ^= t;
            }
        }
        uint64_t t = s[1];
        for (int i = 0; i < 24; i++) {
            unsigned j = KECCAK_PI[i];
            uint64_t tmp = s[j];
            s[j] = rotl64(t, KECCAK_RHO[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = s[j + i];
            for (int i = 0; i < 5; i++) {
                s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        s[0] ^= KECCAK_RC[round];
    }
}

void keccak_init(keccak_ctx_t *ctx, size_t rate_bytes, uint8_t pad) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->rate = rate_bytes;
    ctx->pos = 0;
    ctx->pad = pad;
    ctx->finalized = 0;
}

void keccak_absorb(keccak_ctx_t *ctx, const uint8_t *in, size_t len) {
    for (size_t i = 0; i < len; i++) {
        size_t lane = ctx->pos >> 3;
        unsigned shift = (unsigned)((ctx->pos & 7u) * 8u);
        ctx->s[lane] ^= ((uint64_t)in[i]) << shift;
        ctx->pos++;
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
    }
}

void keccak_finalize(keccak_ctx_t *ctx) {
    if (ctx->finalized) return;
    ctx->s[ctx->pos >> 3] ^= ((uint64_t)ctx->pad) << ((ctx->pos & 7u) * 8u);
    ctx->s[(ctx->rate - 1u) >> 3] ^= 0x80ULL << (((ctx->rate - 1u) & 7u) * 8u);
    keccak_f1600(ctx->s);
    ctx->pos = 0;
    ctx->finalized = 1;
}

void keccak_squeeze(keccak_ctx_t *ctx, uint8_t *out, size_t out_len) {
    if (!ctx->finalized) keccak_finalize(ctx);
    for (size_t i = 0; i < out_len; i++) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
        out[i] = (uint8_t)(ctx->s[ctx->pos >> 3] >> ((ctx->pos & 7u) * 8u));
        ctx->pos++;
    }
}

void sha3_224(const uint8_t *in, size_t len, uint8_t out[28]) {
    keccak_ctx_t c; keccak_init(&c, 144, 0x06); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, 28);
}
void sha3_256(const uint8_t *in, size_t len, uint8_t out[32]) {
    keccak_ctx_t c; keccak_init(&c, 136, 0x06); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, 32);
}
void sha3_384(const uint8_t *in, size_t len, uint8_t out[48]) {
    keccak_ctx_t c; keccak_init(&c, 104, 0x06); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, 48);
}
void sha3_512(const uint8_t *in, size_t len, uint8_t out[64]) {
    keccak_ctx_t c; keccak_init(&c, 72, 0x06); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, 64);
}
void shake128(const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    keccak_ctx_t c; keccak_init(&c, 168, 0x1F); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, out_len);
}
void shake256(const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    keccak_ctx_t c; keccak_init(&c, 136, 0x1F); keccak_absorb(&c, in, len); keccak_squeeze(&c, out, out_len);
}

/* --- SHA-256 / SHA-224 --- */
static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16)
             | ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sha224_init(sha256_ctx_t *ctx) {
    ctx->h[0] = 0xc1059ed8u; ctx->h[1] = 0x367cd507u; ctx->h[2] = 0x3070dd17u; ctx->h[3] = 0xf70e5939u;
    ctx->h[4] = 0xffc00b31u; ctx->h[5] = 0x68581511u; ctx->h[6] = 0x64f98fa7u; ctx->h[7] = 0xbefa4fa4u;
    ctx->total_bytes = 0;
    ctx->out_len = 28;
}

void sha256_init(sha256_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u; ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu; ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->total_bytes = 0;
    ctx->out_len = 32;
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *in, size_t len) {
    size_t idx = (size_t)(ctx->total_bytes & 63u);
    ctx->total_bytes += len;
    size_t i = 0;
    if (idx > 0 && idx + len >= 64) {
        size_t take = 64 - idx;
        memcpy(ctx->buf + idx, in, take);
        sha256_compress(ctx->h, ctx->buf);
        i += take;
        idx = 0;
    }
    for (; i + 64 <= len; i += 64) {
        sha256_compress(ctx->h, in + i);
    }
    if (i < len) {
        memcpy(ctx->buf + idx, in + i, len - i);
    }
}

void sha256_final(sha256_ctx_t *ctx, uint8_t *out) {
    uint64_t bits = ctx->total_bytes * 8ULL;
    size_t idx = (size_t)(ctx->total_bytes & 63u);
    ctx->buf[idx++] = 0x80u;
    if (idx > 56) {
        memset(ctx->buf + idx, 0, 64 - idx);
        sha256_compress(ctx->h, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 56 - idx);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha256_compress(ctx->h, ctx->buf);
    uint8_t tmp[32];
    for (int i = 0; i < 8; i++) {
        tmp[4 * i]     = (uint8_t)(ctx->h[i] >> 24);
        tmp[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
        tmp[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
        tmp[4 * i + 3] = (uint8_t)(ctx->h[i]);
    }
    memcpy(out, tmp, ctx->out_len);
}

void sha224_oneshot(const uint8_t *in, size_t len, uint8_t out[28]) {
    sha256_ctx_t c; sha224_init(&c); sha256_update(&c, in, len); sha256_final(&c, out);
}
void sha256_oneshot(const uint8_t *in, size_t len, uint8_t out[32]) {
    sha256_ctx_t c; sha256_init(&c); sha256_update(&c, in, len); sha256_final(&c, out);
}

/* --- SHA-512 family --- */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static void sha512_compress(uint64_t h[8], const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) v = (v << 8) | block[8 * i + b];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = hh + S1 + ch + K512[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sha384_init(sha512_ctx_t *ctx) {
    ctx->h[0] = 0xcbbb9d5dc1059ed8ULL; ctx->h[1] = 0x629a292a367cd507ULL;
    ctx->h[2] = 0x9159015a3070dd17ULL; ctx->h[3] = 0x152fecd8f70e5939ULL;
    ctx->h[4] = 0x67332667ffc00b31ULL; ctx->h[5] = 0x8eb44a8768581511ULL;
    ctx->h[6] = 0xdb0c2e0d64f98fa7ULL; ctx->h[7] = 0x47b5481dbefa4fa4ULL;
    ctx->total_lo = 0; ctx->total_hi = 0; ctx->out_len = 48;
}

void sha512_init(sha512_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL; ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL; ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL; ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL; ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->total_lo = 0; ctx->total_hi = 0; ctx->out_len = 64;
}

void sha512_224_init(sha512_ctx_t *ctx) {
    ctx->h[0] = 0x8c3d37c819544da2ULL; ctx->h[1] = 0x73e1996689dcd4d6ULL;
    ctx->h[2] = 0x1dfab7ae32ff9c82ULL; ctx->h[3] = 0x679dd514582f9fcfULL;
    ctx->h[4] = 0x0f6d2b697bd44da8ULL; ctx->h[5] = 0x77e36f7304c48942ULL;
    ctx->h[6] = 0x3f9d85a86a1d36c8ULL; ctx->h[7] = 0x1112e6ad91d692a1ULL;
    ctx->total_lo = 0; ctx->total_hi = 0; ctx->out_len = 28;
}

void sha512_256_init(sha512_ctx_t *ctx) {
    ctx->h[0] = 0x22312194fc2bf72cULL; ctx->h[1] = 0x9f555fa3c84c64c2ULL;
    ctx->h[2] = 0x2393b86b6f53b151ULL; ctx->h[3] = 0x963877195940eabdULL;
    ctx->h[4] = 0x96283ee2a88effe3ULL; ctx->h[5] = 0xbe5e1e2553863992ULL;
    ctx->h[6] = 0x2b0199fc2c85b8aaULL; ctx->h[7] = 0x0eb72ddc81c52ca2ULL;
    ctx->total_lo = 0; ctx->total_hi = 0; ctx->out_len = 32;
}

void sha512_update(sha512_ctx_t *ctx, const uint8_t *in, size_t len) {
    size_t idx = (size_t)(ctx->total_lo & 127u);
    uint64_t prev = ctx->total_lo;
    ctx->total_lo += len;
    if (ctx->total_lo < prev) ctx->total_hi++;
    size_t i = 0;
    if (idx > 0 && idx + len >= 128) {
        size_t take = 128 - idx;
        memcpy(ctx->buf + idx, in, take);
        sha512_compress(ctx->h, ctx->buf);
        i += take;
        idx = 0;
    }
    for (; i + 128 <= len; i += 128) {
        sha512_compress(ctx->h, in + i);
    }
    if (i < len) {
        memcpy(ctx->buf + idx, in + i, len - i);
    }
}

void sha512_final(sha512_ctx_t *ctx, uint8_t *out) {
    uint64_t bits_lo = ctx->total_lo << 3;
    uint64_t bits_hi = (ctx->total_hi << 3) | (ctx->total_lo >> 61);
    size_t idx = (size_t)(ctx->total_lo & 127u);
    ctx->buf[idx++] = 0x80u;
    if (idx > 112) {
        memset(ctx->buf + idx, 0, 128 - idx);
        sha512_compress(ctx->h, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 112 - idx);
    for (int i = 0; i < 8; i++) {
        ctx->buf[112 + i] = (uint8_t)(bits_hi >> (56 - 8 * i));
        ctx->buf[120 + i] = (uint8_t)(bits_lo >> (56 - 8 * i));
    }
    sha512_compress(ctx->h, ctx->buf);
    uint8_t tmp[64];
    for (int i = 0; i < 8; i++) {
        for (int b = 0; b < 8; b++) {
            tmp[8 * i + b] = (uint8_t)(ctx->h[i] >> (56 - 8 * b));
        }
    }
    memcpy(out, tmp, ctx->out_len);
}

void sha384_oneshot(const uint8_t *in, size_t len, uint8_t out[48]) {
    sha512_ctx_t c; sha384_init(&c); sha512_update(&c, in, len); sha512_final(&c, out);
}
void sha512_oneshot(const uint8_t *in, size_t len, uint8_t out[64]) {
    sha512_ctx_t c; sha512_init(&c); sha512_update(&c, in, len); sha512_final(&c, out);
}
void sha512_224_oneshot(const uint8_t *in, size_t len, uint8_t out[28]) {
    sha512_ctx_t c; sha512_224_init(&c); sha512_update(&c, in, len); sha512_final(&c, out);
}
void sha512_256_oneshot(const uint8_t *in, size_t len, uint8_t out[32]) {
    sha512_ctx_t c; sha512_256_init(&c); sha512_update(&c, in, len); sha512_final(&c, out);
}

/* --- HMAC & MGF1 --- */
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t kpad[64];
    memset(kpad, 0, 64);
    if (key_len > 64) {
        sha256_oneshot(key, key_len, kpad);
    } else {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = kpad[i] ^ 0x36u;
        opad[i] = kpad[i] ^ 0x5cu;
    }
    uint8_t inner[32];
    sha256_ctx_t c;
    sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, msg, msg_len); sha256_final(&c, inner);
    sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}

void hmac_sha512(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[64]) {
    uint8_t kpad[128];
    memset(kpad, 0, 128);
    if (key_len > 128) {
        sha512_oneshot(key, key_len, kpad);
    } else {
        memcpy(kpad, key, key_len);
    }
    uint8_t ipad[128], opad[128];
    for (int i = 0; i < 128; i++) {
        ipad[i] = kpad[i] ^ 0x36u;
        opad[i] = kpad[i] ^ 0x5cu;
    }
    uint8_t inner[64];
    sha512_ctx_t c;
    sha512_init(&c); sha512_update(&c, ipad, 128); sha512_update(&c, msg, msg_len); sha512_final(&c, inner);
    sha512_init(&c); sha512_update(&c, opad, 128); sha512_update(&c, inner, 64); sha512_final(&c, out);
}

void mgf1_sha256(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) {
    uint32_t ctr = 0;
    size_t pos = 0;
    while (pos < out_len) {
        uint8_t c4[4] = { (uint8_t)(ctr >> 24), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 8), (uint8_t)ctr };
        uint8_t blk[32];
        sha256_ctx_t c;
        sha256_init(&c); sha256_update(&c, seed, seed_len); sha256_update(&c, c4, 4); sha256_final(&c, blk);
        size_t take = (out_len - pos < 32) ? (out_len - pos) : 32;
        memcpy(out + pos, blk, take);
        pos += take;
        ctr++;
    }
}

void mgf1_sha512(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) {
    uint32_t ctr = 0;
    size_t pos = 0;
    while (pos < out_len) {
        uint8_t c4[4] = { (uint8_t)(ctr >> 24), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 8), (uint8_t)ctr };
        uint8_t blk[64];
        sha512_ctx_t c;
        sha512_init(&c); sha512_update(&c, seed, seed_len); sha512_update(&c, c4, 4); sha512_final(&c, blk);
        size_t take = (out_len - pos < 64) ? (out_len - pos) : 64;
        memcpy(out + pos, blk, take);
        pos += take;
        ctr++;
    }
}

size_t pqc_prehash_oid_and_digest(const char *hash_alg, const uint8_t *msg, size_t msg_len, uint8_t out[80]) {
    /* DER prefix for 2.16.840.1.101.3.4.2.<id>: 06 09 60 86 48 01 65 03 04 02 <id> */
    static const uint8_t oid_prefix[10] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
    memcpy(out, oid_prefix, 10);
    if (strcmp(hash_alg, "SHA2-256") == 0 || strcmp(hash_alg, "SHA-256") == 0) {
        out[10] = 0x01; sha256_oneshot(msg, msg_len, out + 11); return 11 + 32;
    }
    if (strcmp(hash_alg, "SHA2-384") == 0 || strcmp(hash_alg, "SHA-384") == 0) {
        out[10] = 0x02; sha384_oneshot(msg, msg_len, out + 11); return 11 + 48;
    }
    if (strcmp(hash_alg, "SHA2-512") == 0 || strcmp(hash_alg, "SHA-512") == 0) {
        out[10] = 0x03; sha512_oneshot(msg, msg_len, out + 11); return 11 + 64;
    }
    if (strcmp(hash_alg, "SHA2-224") == 0 || strcmp(hash_alg, "SHA-224") == 0) {
        out[10] = 0x04; sha224_oneshot(msg, msg_len, out + 11); return 11 + 28;
    }
    if (strcmp(hash_alg, "SHA2-512/224") == 0 || strcmp(hash_alg, "SHA-512/224") == 0) {
        out[10] = 0x05; sha512_224_oneshot(msg, msg_len, out + 11); return 11 + 28;
    }
    if (strcmp(hash_alg, "SHA2-512/256") == 0 || strcmp(hash_alg, "SHA-512/256") == 0) {
        out[10] = 0x06; sha512_256_oneshot(msg, msg_len, out + 11); return 11 + 32;
    }
    if (strcmp(hash_alg, "SHA3-224") == 0) {
        out[10] = 0x07; sha3_224(msg, msg_len, out + 11); return 11 + 28;
    }
    if (strcmp(hash_alg, "SHA3-256") == 0) {
        out[10] = 0x08; sha3_256(msg, msg_len, out + 11); return 11 + 32;
    }
    if (strcmp(hash_alg, "SHA3-384") == 0) {
        out[10] = 0x09; sha3_384(msg, msg_len, out + 11); return 11 + 48;
    }
    if (strcmp(hash_alg, "SHA3-512") == 0) {
        out[10] = 0x0a; sha3_512(msg, msg_len, out + 11); return 11 + 64;
    }
    if (strcmp(hash_alg, "SHAKE-128") == 0 || strcmp(hash_alg, "SHAKE128") == 0) {
        out[10] = 0x0b; shake128(msg, msg_len, out + 11, 32); return 11 + 32;
    }
    if (strcmp(hash_alg, "SHAKE-256") == 0 || strcmp(hash_alg, "SHAKE256") == 0) {
        out[10] = 0x0c; shake256(msg, msg_len, out + 11, 64); return 11 + 64;
    }
    return 0;
}
