/*
 * slh_dsa.c — Self-contained NIST FIPS 205 Stateless Hash-Based Digital Signature Standard
 * Supports all 12 parameter sets (SHA2 / SHAKE x 128/192/256 x s/f).
 */
#include "slh_dsa.h"
#include "hash.h"
#include <stdlib.h>
#include <string.h>

static const slh_dsa_params_t SLH_PARAMS[12] = {
    { "SLH-DSA-SHA2-128s",  0, 16, 63,  7, 9, 12, 14, 32, 35, 30, 32,  64,  7856 },
    { "SLH-DSA-SHA2-128f",  0, 16, 66, 22, 3,  6, 33, 32, 35, 34, 32,  64, 17088 },
    { "SLH-DSA-SHA2-192s",  0, 24, 63,  7, 9, 14, 17, 48, 51, 39, 48,  96, 16224 },
    { "SLH-DSA-SHA2-192f",  0, 24, 66, 22, 3,  8, 33, 48, 51, 42, 48,  96, 35664 },
    { "SLH-DSA-SHA2-256s",  0, 32, 64,  8, 8, 14, 22, 64, 67, 47, 64, 128, 29792 },
    { "SLH-DSA-SHA2-256f",  0, 32, 68, 17, 4,  9, 35, 64, 67, 49, 64, 128, 49856 },
    { "SLH-DSA-SHAKE-128s", 1, 16, 63,  7, 9, 12, 14, 32, 35, 30, 32,  64,  7856 },
    { "SLH-DSA-SHAKE-128f", 1, 16, 66, 22, 3,  6, 33, 32, 35, 34, 32,  64, 17088 },
    { "SLH-DSA-SHAKE-192s", 1, 24, 63,  7, 9, 14, 17, 48, 51, 39, 48,  96, 16224 },
    { "SLH-DSA-SHAKE-192f", 1, 24, 66, 22, 3,  8, 33, 48, 51, 42, 48,  96, 35664 },
    { "SLH-DSA-SHAKE-256s", 1, 32, 64,  8, 8, 14, 22, 64, 67, 47, 64, 128, 29792 },
    { "SLH-DSA-SHAKE-256f", 1, 32, 68, 17, 4,  9, 35, 64, 67, 49, 64, 128, 49856 }
};

const slh_dsa_params_t *slh_dsa_get_params(const char *name) {
    for (int i = 0; i < 12; i++) {
        if (strcmp(SLH_PARAMS[i].name, name) == 0) return &SLH_PARAMS[i];
    }
    return NULL;
}

/* ADRS types (FIPS 205 Sec 4.2) */
#define ADRS_WOTS_HASH  0u
#define ADRS_WOTS_PK    1u
#define ADRS_TREE       2u
#define ADRS_FORS_TREE  3u
#define ADRS_FORS_ROOTS 4u
#define ADRS_WOTS_PRF   5u
#define ADRS_FORS_PRF   6u

typedef struct {
    uint8_t b[32];
} adrs_t;

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void adrs_zero(adrs_t *a) { memset(a->b, 0, 32); }
static inline void adrs_set_layer(adrs_t *a, uint32_t l) { put_be32(a->b, l); }
static inline void adrs_set_tree(adrs_t *a, uint64_t t) {
    memset(a->b + 4, 0, 4);
    for (int i = 0; i < 8; i++) a->b[8 + i] = (uint8_t)(t >> (56 - 8 * i));
}
static inline void adrs_set_type_and_clear(adrs_t *a, uint32_t type) {
    put_be32(a->b + 16, type);
    memset(a->b + 20, 0, 12);
}
static inline void adrs_set_kp(adrs_t *a, uint32_t kp) { put_be32(a->b + 20, kp); }
static inline uint32_t adrs_get_kp(const adrs_t *a) { return get_be32(a->b + 20); }
static inline void adrs_set_chain(adrs_t *a, uint32_t c) { put_be32(a->b + 24, c); }
static inline void adrs_set_tree_height(adrs_t *a, uint32_t h) { put_be32(a->b + 24, h); }
static inline void adrs_set_hash(adrs_t *a, uint32_t h) { put_be32(a->b + 28, h); }
static inline void adrs_set_tree_index(adrs_t *a, uint32_t idx) { put_be32(a->b + 28, idx); }

static void adrs_compress(const adrs_t *a, uint8_t c[22]) {
    c[0] = a->b[3];
    memcpy(c + 1, a->b + 8, 8);
    c[9] = a->b[19];
    memcpy(c + 10, a->b + 20, 12);
}

/* Tweakable hash functions (FIPS 205 Sec 11.1 & 11.2) */
static void slh_prf(const slh_dsa_params_t *p, const uint8_t *pk_seed, const uint8_t *sk_seed,
                    const adrs_t *adrs, uint8_t *out) {
    size_t n = (size_t)p->n;
    if (p->is_shake) {
        keccak_ctx_t k;
        keccak_init(&k, 136, 0x1F);
        keccak_absorb(&k, pk_seed, n);
        keccak_absorb(&k, adrs->b, 32);
        keccak_absorb(&k, sk_seed, n);
        keccak_squeeze(&k, out, n);
    } else {
        uint8_t blk[64];
        memset(blk, 0, 64);
        memcpy(blk, pk_seed, n);
        uint8_t ac[22], digest[32];
        adrs_compress(adrs, ac);
        sha256_ctx_t c;
        sha256_init(&c);
        sha256_update(&c, blk, 64);
        sha256_update(&c, ac, 22);
        sha256_update(&c, sk_seed, n);
        sha256_final(&c, digest);
        memcpy(out, digest, n);
    }
}

/* T_l (also covers F when len == n and H when len == 2*n; Note: in SHA2 cat 3/5, F uses SHA-256 while H and T_l (l>=2) use SHA-512!) */
static void slh_f(const slh_dsa_params_t *p, const uint8_t *pk_seed, const adrs_t *adrs,
                  const uint8_t *m1, uint8_t *out) {
    size_t n = (size_t)p->n;
    if (p->is_shake) {
        keccak_ctx_t k;
        keccak_init(&k, 136, 0x1F);
        keccak_absorb(&k, pk_seed, n);
        keccak_absorb(&k, adrs->b, 32);
        keccak_absorb(&k, m1, n);
        keccak_squeeze(&k, out, n);
    } else {
        uint8_t blk[64];
        memset(blk, 0, 64);
        memcpy(blk, pk_seed, n);
        uint8_t ac[22], digest[32];
        adrs_compress(adrs, ac);
        sha256_ctx_t c;
        sha256_init(&c);
        sha256_update(&c, blk, 64);
        sha256_update(&c, ac, 22);
        sha256_update(&c, m1, n);
        sha256_final(&c, digest);
        memcpy(out, digest, n);
    }
}

static void slh_tl(const slh_dsa_params_t *p, const uint8_t *pk_seed, const adrs_t *adrs,
                   const uint8_t *ml, size_t ml_bytes, uint8_t *out) {
    size_t n = (size_t)p->n;
    if (ml_bytes == n) {
        slh_f(p, pk_seed, adrs, ml, out);
        return;
    }
    if (p->is_shake) {
        keccak_ctx_t k;
        keccak_init(&k, 136, 0x1F);
        keccak_absorb(&k, pk_seed, n);
        keccak_absorb(&k, adrs->b, 32);
        keccak_absorb(&k, ml, ml_bytes);
        keccak_squeeze(&k, out, n);
    } else if (p->n == 16) {
        uint8_t blk[64];
        memset(blk, 0, 64);
        memcpy(blk, pk_seed, n);
        uint8_t ac[22], digest[32];
        adrs_compress(adrs, ac);
        sha256_ctx_t c;
        sha256_init(&c);
        sha256_update(&c, blk, 64);
        sha256_update(&c, ac, 22);
        sha256_update(&c, ml, ml_bytes);
        sha256_final(&c, digest);
        memcpy(out, digest, n);
    } else {
        uint8_t blk[128];
        memset(blk, 0, 128);
        memcpy(blk, pk_seed, n);
        uint8_t ac[22], digest[64];
        adrs_compress(adrs, ac);
        sha512_ctx_t c;
        sha512_init(&c);
        sha512_update(&c, blk, 128);
        sha512_update(&c, ac, 22);
        sha512_update(&c, ml, ml_bytes);
        sha512_final(&c, digest);
        memcpy(out, digest, n);
    }
}

static void slh_prf_msg(const slh_dsa_params_t *p, const uint8_t *sk_prf, const uint8_t *opt_rand,
                        const uint8_t *m_prime, size_t m_len, uint8_t *out_r) {
    size_t n = (size_t)p->n;
    if (p->is_shake) {
        keccak_ctx_t k;
        keccak_init(&k, 136, 0x1F);
        keccak_absorb(&k, sk_prf, n);
        keccak_absorb(&k, opt_rand, n);
        if (m_len > 0) keccak_absorb(&k, m_prime, m_len);
        keccak_squeeze(&k, out_r, n);
    } else {
        size_t cat_len = n + m_len;
        uint8_t *buf = (uint8_t *)malloc(cat_len > 0 ? cat_len : 1u);
        memcpy(buf, opt_rand, n);
        if (m_len > 0) memcpy(buf + n, m_prime, m_len);
        if (p->n == 16) {
            uint8_t mac[32];
            hmac_sha256(sk_prf, n, buf, cat_len, mac);
            memcpy(out_r, mac, n);
        } else {
            uint8_t mac[64];
            hmac_sha512(sk_prf, n, buf, cat_len, mac);
            memcpy(out_r, mac, n);
        }
        free(buf);
    }
}

static void slh_h_msg(const slh_dsa_params_t *p, const uint8_t *R, const uint8_t *pk_seed,
                      const uint8_t *pk_root, const uint8_t *m_prime, size_t m_len, uint8_t *out_digest) {
    size_t n = (size_t)p->n;
    if (p->is_shake) {
        keccak_ctx_t k;
        keccak_init(&k, 136, 0x1F);
        keccak_absorb(&k, R, n);
        keccak_absorb(&k, pk_seed, n);
        keccak_absorb(&k, pk_root, n);
        if (m_len > 0) keccak_absorb(&k, m_prime, m_len);
        keccak_squeeze(&k, out_digest, (size_t)p->m);
    } else if (p->n == 16) {
        uint8_t inner[32];
        sha256_ctx_t c;
        sha256_init(&c);
        sha256_update(&c, R, n);
        sha256_update(&c, pk_seed, n);
        sha256_update(&c, pk_root, n);
        if (m_len > 0) sha256_update(&c, m_prime, m_len);
        sha256_final(&c, inner);
        uint8_t seed[64];
        memcpy(seed, R, n);
        memcpy(seed + n, pk_seed, n);
        memcpy(seed + 2 * n, inner, 32);
        mgf1_sha256(seed, 2 * n + 32, out_digest, (size_t)p->m);
    } else {
        uint8_t inner[64];
        sha512_ctx_t c;
        sha512_init(&c);
        sha512_update(&c, R, n);
        sha512_update(&c, pk_seed, n);
        sha512_update(&c, pk_root, n);
        if (m_len > 0) sha512_update(&c, m_prime, m_len);
        sha512_final(&c, inner);
        uint8_t seed[128];
        memcpy(seed, R, n);
        memcpy(seed + n, pk_seed, n);
        memcpy(seed + 2 * n, inner, 64);
        mgf1_sha512(seed, 2 * n + 64, out_digest, (size_t)p->m);
    }
}

static void base_2b(const uint8_t *x, int b, int out_len, uint32_t *out) {
    int in_idx = 0;
    int bits = 0;
    uint32_t total = 0;
    uint32_t mask = (1u << b) - 1u;
    for (int o = 0; o < out_len; o++) {
        while (bits < b) {
            total = (total << 8) | x[in_idx++];
            bits += 8;
        }
        bits -= b;
        out[o] = (total >> bits) & mask;
    }
}

static void wots_chain(const slh_dsa_params_t *p, const uint8_t *x, int start_i, int steps_s,
                       const uint8_t *pk_seed, adrs_t *adrs, uint8_t *out) {
    memcpy(out, x, (size_t)p->n);
    for (int j = start_i; j < start_i + steps_s; j++) {
        adrs_set_hash(adrs, (uint32_t)j);
        slh_f(p, pk_seed, adrs, out, out);
    }
}

static void wots_msg_and_csum(const slh_dsa_params_t *p, const uint8_t *M, uint32_t msg_w[67]) {
    base_2b(M, 4, p->len1, msg_w);
    uint32_t csum = 0;
    for (int i = 0; i < p->len1; i++) csum += 15u - msg_w[i];
    csum <<= 4; /* (8 - ((3 * 4) % 8)) % 8 == 4 */
    uint8_t cbytes[2] = { (uint8_t)(csum >> 8), (uint8_t)csum };
    base_2b(cbytes, 4, 3, msg_w + p->len1);
}

static void wots_pkgen(const slh_dsa_params_t *p, const uint8_t *sk_seed, const uint8_t *pk_seed,
                       adrs_t *adrs, uint8_t *pk_out) {
    size_t n = (size_t)p->n;
    uint32_t kp = adrs_get_kp(adrs);
    adrs_t sk_adrs = *adrs;
    adrs_set_type_and_clear(&sk_adrs, ADRS_WOTS_PRF);
    adrs_set_kp(&sk_adrs, kp);

    uint8_t tmp[67 * 32];
    for (int i = 0; i < p->len; i++) {
        adrs_set_chain(&sk_adrs, (uint32_t)i);
        uint8_t sk_i[32];
        slh_prf(p, pk_seed, sk_seed, &sk_adrs, sk_i);
        adrs_set_chain(adrs, (uint32_t)i);
        wots_chain(p, sk_i, 0, 15, pk_seed, adrs, tmp + (size_t)i * n);
    }
    adrs_t pk_adrs = *adrs;
    adrs_set_type_and_clear(&pk_adrs, ADRS_WOTS_PK);
    adrs_set_kp(&pk_adrs, kp);
    slh_tl(p, pk_seed, &pk_adrs, tmp, (size_t)p->len * n, pk_out);
}

static void wots_sign(const slh_dsa_params_t *p, const uint8_t *M, const uint8_t *sk_seed,
                      const uint8_t *pk_seed, adrs_t *adrs, uint8_t *sig_out) {
    size_t n = (size_t)p->n;
    uint32_t msg_w[67];
    wots_msg_and_csum(p, M, msg_w);
    uint32_t kp = adrs_get_kp(adrs);
    adrs_t sk_adrs = *adrs;
    adrs_set_type_and_clear(&sk_adrs, ADRS_WOTS_PRF);
    adrs_set_kp(&sk_adrs, kp);

    for (int i = 0; i < p->len; i++) {
        adrs_set_chain(&sk_adrs, (uint32_t)i);
        uint8_t sk_i[32];
        slh_prf(p, pk_seed, sk_seed, &sk_adrs, sk_i);
        adrs_set_chain(adrs, (uint32_t)i);
        wots_chain(p, sk_i, 0, (int)msg_w[i], pk_seed, adrs, sig_out + (size_t)i * n);
    }
}

static void wots_pk_from_sig(const slh_dsa_params_t *p, const uint8_t *sig, const uint8_t *M,
                             const uint8_t *pk_seed, adrs_t *adrs, uint8_t *pk_out) {
    size_t n = (size_t)p->n;
    uint32_t msg_w[67];
    wots_msg_and_csum(p, M, msg_w);
    uint8_t tmp[67 * 32];
    for (int i = 0; i < p->len; i++) {
        adrs_set_chain(adrs, (uint32_t)i);
        wots_chain(p, sig + (size_t)i * n, (int)msg_w[i], 15 - (int)msg_w[i], pk_seed, adrs, tmp + (size_t)i * n);
    }
    uint32_t kp = adrs_get_kp(adrs);
    adrs_t pk_adrs = *adrs;
    adrs_set_type_and_clear(&pk_adrs, ADRS_WOTS_PK);
    adrs_set_kp(&pk_adrs, kp);
    slh_tl(p, pk_seed, &pk_adrs, tmp, (size_t)p->len * n, pk_out);
}

/* XMSS subtree node & sign / verify */
static void xmss_node(const slh_dsa_params_t *p, const uint8_t *sk_seed, uint32_t i, uint32_t z,
                      const uint8_t *pk_seed, adrs_t *adrs, uint8_t *out) {
    size_t n = (size_t)p->n;
    if (z == 0) {
        adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
        adrs_set_kp(adrs, i);
        wots_pkgen(p, sk_seed, pk_seed, adrs, out);
    } else {
        uint8_t lr[64];
        xmss_node(p, sk_seed, 2u * i, z - 1u, pk_seed, adrs, lr);
        xmss_node(p, sk_seed, 2u * i + 1u, z - 1u, pk_seed, adrs, lr + n);
        adrs_set_type_and_clear(adrs, ADRS_TREE);
        adrs_set_tree_height(adrs, z);
        adrs_set_tree_index(adrs, i);
        slh_tl(p, pk_seed, adrs, lr, 2u * n, out);
    }
}

static void xmss_sign(const slh_dsa_params_t *p, const uint8_t *M, const uint8_t *sk_seed,
                      uint32_t idx, const uint8_t *pk_seed, adrs_t *adrs, uint8_t *sig_xmss) {
    size_t n = (size_t)p->n;
    size_t wots_bytes = (size_t)p->len * n;
    for (int j = 0; j < p->hp; j++) {
        uint32_t k = (idx >> j) ^ 1u;
        xmss_node(p, sk_seed, k, (uint32_t)j, pk_seed, adrs, sig_xmss + wots_bytes + (size_t)j * n);
    }
    adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
    adrs_set_kp(adrs, idx);
    wots_sign(p, M, sk_seed, pk_seed, adrs, sig_xmss);
}

static void xmss_pk_from_sig(const slh_dsa_params_t *p, uint32_t idx, const uint8_t *sig_xmss,
                             const uint8_t *M, const uint8_t *pk_seed, adrs_t *adrs, uint8_t *out_root) {
    size_t n = (size_t)p->n;
    size_t wots_bytes = (size_t)p->len * n;
    adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
    adrs_set_kp(adrs, idx);
    uint8_t node0[32];
    wots_pk_from_sig(p, sig_xmss, M, pk_seed, adrs, node0);

    adrs_set_type_and_clear(adrs, ADRS_TREE);
    adrs_set_tree_index(adrs, idx);
    uint32_t cur_idx = idx;
    for (int k = 0; k < p->hp; k++) {
        adrs_set_tree_height(adrs, (uint32_t)(k + 1));
        const uint8_t *auth_k = sig_xmss + wots_bytes + (size_t)k * n;
        uint8_t lr[64];
        if ((cur_idx & 1u) == 0u) {
            cur_idx >>= 1;
            adrs_set_tree_index(adrs, cur_idx);
            memcpy(lr, node0, n);
            memcpy(lr + n, auth_k, n);
        } else {
            cur_idx = (cur_idx - 1u) >> 1;
            adrs_set_tree_index(adrs, cur_idx);
            memcpy(lr, auth_k, n);
            memcpy(lr + n, node0, n);
        }
        slh_tl(p, pk_seed, adrs, lr, 2u * n, node0);
    }
    memcpy(out_root, node0, n);
}

/* FORS trees */
static void fors_sk_gen(const slh_dsa_params_t *p, const uint8_t *sk_seed, const uint8_t *pk_seed,
                        adrs_t *adrs, uint32_t idx, uint8_t *out) {
    uint32_t kp = adrs_get_kp(adrs);
    adrs_t sk_adrs = *adrs;
    adrs_set_type_and_clear(&sk_adrs, ADRS_FORS_PRF);
    adrs_set_kp(&sk_adrs, kp);
    adrs_set_tree_index(&sk_adrs, idx);
    slh_prf(p, pk_seed, sk_seed, &sk_adrs, out);
}

static void fors_node(const slh_dsa_params_t *p, const uint8_t *sk_seed, uint32_t i, uint32_t z,
                      const uint8_t *pk_seed, adrs_t *adrs, uint8_t *out) {
    size_t n = (size_t)p->n;
    if (z == 0) {
        uint8_t sk[32];
        fors_sk_gen(p, sk_seed, pk_seed, adrs, i, sk);
        adrs_set_tree_height(adrs, 0);
        adrs_set_tree_index(adrs, i);
        slh_f(p, pk_seed, adrs, sk, out);
    } else {
        uint8_t lr[64];
        fors_node(p, sk_seed, 2u * i, z - 1u, pk_seed, adrs, lr);
        fors_node(p, sk_seed, 2u * i + 1u, z - 1u, pk_seed, adrs, lr + n);
        adrs_set_tree_height(adrs, z);
        adrs_set_tree_index(adrs, i);
        slh_tl(p, pk_seed, adrs, lr, 2u * n, out);
    }
}

static void fors_sign(const slh_dsa_params_t *p, const uint8_t *md, const uint8_t *sk_seed,
                      const uint8_t *pk_seed, adrs_t *adrs, uint8_t *sig_fors) {
    size_t n = (size_t)p->n;
    uint32_t indices[35];
    base_2b(md, p->a, p->k, indices);
    size_t tree_sig_bytes = (size_t)(1 + p->a) * n;
    uint32_t two_a = 1u << p->a;
    for (int i = 0; i < p->k; i++) {
        uint8_t *dst = sig_fors + (size_t)i * tree_sig_bytes;
        fors_sk_gen(p, sk_seed, pk_seed, adrs, (uint32_t)i * two_a + indices[i], dst);
        for (int j = 0; j < p->a; j++) {
            uint32_t s = (indices[i] >> j) ^ 1u;
            fors_node(p, sk_seed, (uint32_t)i * (1u << (p->a - j)) + s, (uint32_t)j, pk_seed, adrs, dst + (size_t)(1 + j) * n);
        }
    }
}

static void fors_pk_from_sig(const slh_dsa_params_t *p, const uint8_t *sig_fors, const uint8_t *md,
                             const uint8_t *pk_seed, adrs_t *adrs, uint8_t *pk_out) {
    size_t n = (size_t)p->n;
    uint32_t indices[35];
    base_2b(md, p->a, p->k, indices);
    size_t tree_sig_bytes = (size_t)(1 + p->a) * n;
    uint32_t two_a = 1u << p->a;
    uint8_t roots[35 * 32];

    for (int i = 0; i < p->k; i++) {
        const uint8_t *src = sig_fors + (size_t)i * tree_sig_bytes;
        adrs_set_tree_height(adrs, 0);
        uint32_t cur_idx = (uint32_t)i * two_a + indices[i];
        adrs_set_tree_index(adrs, cur_idx);
        uint8_t node0[32];
        slh_f(p, pk_seed, adrs, src, node0);

        for (int j = 0; j < p->a; j++) {
            adrs_set_tree_height(adrs, (uint32_t)(j + 1));
            const uint8_t *auth_j = src + (size_t)(1 + j) * n;
            uint8_t lr[64];
            if (((indices[i] >> j) & 1u) == 0u) {
                cur_idx >>= 1;
                adrs_set_tree_index(adrs, cur_idx);
                memcpy(lr, node0, n);
                memcpy(lr + n, auth_j, n);
            } else {
                cur_idx = (cur_idx - 1u) >> 1;
                adrs_set_tree_index(adrs, cur_idx);
                memcpy(lr, auth_j, n);
                memcpy(lr + n, node0, n);
            }
            slh_tl(p, pk_seed, adrs, lr, 2u * n, node0);
        }
        memcpy(roots + (size_t)i * n, node0, n);
    }
    uint32_t kp = adrs_get_kp(adrs);
    adrs_t pk_adrs = *adrs;
    adrs_set_type_and_clear(&pk_adrs, ADRS_FORS_ROOTS);
    adrs_set_kp(&pk_adrs, kp);
    slh_tl(p, pk_seed, &pk_adrs, roots, (size_t)p->k * n, pk_out);
}

static uint64_t be_bytes_to_u64(const uint8_t *b, int len) {
    uint64_t v = 0;
    for (int i = 0; i < len; i++) v = (v << 8) | b[i];
    return v;
}

static void split_digest(const slh_dsa_params_t *p, const uint8_t *digest,
                         const uint8_t **md_out, uint64_t *idx_tree_out, uint32_t *idx_leaf_out) {
    int ka_bytes = (p->k * p->a + 7) / 8;
    int tree_bits = p->h - p->hp;
    int tree_bytes = (tree_bits + 7) / 8;
    int leaf_bytes = (p->hp + 7) / 8;

    *md_out = digest;
    uint64_t raw_tree = be_bytes_to_u64(digest + ka_bytes, tree_bytes);
    uint64_t tree_mask = (tree_bits == 64) ? UINT64_MAX : ((1ULL << tree_bits) - 1ULL);
    *idx_tree_out = raw_tree & tree_mask;

    uint64_t raw_leaf = be_bytes_to_u64(digest + ka_bytes + tree_bytes, leaf_bytes);
    *idx_leaf_out = (uint32_t)(raw_leaf & ((1ULL << p->hp) - 1ULL));
}

int slh_dsa_keygen_internal(const slh_dsa_params_t *p,
                            const uint8_t *sk_seed, const uint8_t *sk_prf, const uint8_t *pk_seed,
                            uint8_t *pk_out, uint8_t *sk_out) {
    if (!p) return 0;
    size_t n = (size_t)p->n;
    adrs_t adrs;
    adrs_zero(&adrs);
    adrs_set_layer(&adrs, (uint32_t)(p->d - 1));
    uint8_t pk_root[32];
    xmss_node(p, sk_seed, 0, (uint32_t)p->hp, pk_seed, &adrs, pk_root);

    memcpy(pk_out, pk_seed, n);
    memcpy(pk_out + n, pk_root, n);

    memcpy(sk_out, sk_seed, n);
    memcpy(sk_out + n, sk_prf, n);
    memcpy(sk_out + 2 * n, pk_seed, n);
    memcpy(sk_out + 3 * n, pk_root, n);
    return 1;
}

int slh_dsa_sign_internal(const slh_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                          const uint8_t *m_prime, size_t m_prime_len,
                          const uint8_t *addrnd, uint8_t *sig_out) {
    if (!p || !sk || sk_len != p->sk_bytes) return 0;
    size_t n = (size_t)p->n;
    const uint8_t *sk_seed = sk;
    const uint8_t *sk_prf  = sk + n;
    const uint8_t *pk_seed = sk + 2 * n;
    const uint8_t *pk_root = sk + 3 * n;
    const uint8_t *opt_rand = addrnd ? addrnd : pk_seed;

    slh_prf_msg(p, sk_prf, opt_rand, m_prime, m_prime_len, sig_out);
    uint8_t digest[64];
    slh_h_msg(p, sig_out, pk_seed, pk_root, m_prime, m_prime_len, digest);

    const uint8_t *md = NULL;
    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    adrs_t adrs;
    adrs_zero(&adrs);
    adrs_set_tree(&adrs, idx_tree);
    adrs_set_type_and_clear(&adrs, ADRS_FORS_TREE);
    adrs_set_kp(&adrs, idx_leaf);

    size_t fors_bytes = (size_t)p->k * (size_t)(1 + p->a) * n;
    fors_sign(p, md, sk_seed, pk_seed, &adrs, sig_out + n);

    uint8_t pk_fors[32];
    fors_pk_from_sig(p, sig_out + n, md, pk_seed, &adrs, pk_fors);

    size_t xmss_bytes = (size_t)(p->len + p->hp) * n;
    uint8_t cur_msg[32];
    memcpy(cur_msg, pk_fors, n);
    uint64_t cur_tree = idx_tree;
    uint32_t cur_leaf = idx_leaf;

    for (int j = 0; j < p->d; j++) {
        adrs_t h_adrs;
        adrs_zero(&h_adrs);
        adrs_set_layer(&h_adrs, (uint32_t)j);
        adrs_set_tree(&h_adrs, cur_tree);
        uint8_t *dst_xmss = sig_out + n + fors_bytes + (size_t)j * xmss_bytes;
        xmss_sign(p, cur_msg, sk_seed, cur_leaf, pk_seed, &h_adrs, dst_xmss);
        if (j < p->d - 1) {
            xmss_pk_from_sig(p, cur_leaf, dst_xmss, cur_msg, pk_seed, &h_adrs, cur_msg);
            cur_leaf = (uint32_t)(cur_tree & ((1ULL << p->hp) - 1ULL));
            cur_tree >>= p->hp;
        }
    }
    return 1;
}

int slh_dsa_verify_internal(const slh_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                            const uint8_t *m_prime, size_t m_prime_len,
                            const uint8_t *sig, size_t sig_len) {
    if (!p || !pk || !sig || pk_len != p->pk_bytes || sig_len != p->sig_bytes) return 0;
    size_t n = (size_t)p->n;
    const uint8_t *pk_seed = pk;
    const uint8_t *pk_root = pk + n;
    const uint8_t *R = sig;

    uint8_t digest[64];
    slh_h_msg(p, R, pk_seed, pk_root, m_prime, m_prime_len, digest);

    const uint8_t *md = NULL;
    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    adrs_t adrs;
    adrs_zero(&adrs);
    adrs_set_tree(&adrs, idx_tree);
    adrs_set_type_and_clear(&adrs, ADRS_FORS_TREE);
    adrs_set_kp(&adrs, idx_leaf);

    size_t fors_bytes = (size_t)p->k * (size_t)(1 + p->a) * n;
    uint8_t cur_node[32];
    fors_pk_from_sig(p, sig + n, md, pk_seed, &adrs, cur_node);

    size_t xmss_bytes = (size_t)(p->len + p->hp) * n;
    uint64_t cur_tree = idx_tree;
    uint32_t cur_leaf = idx_leaf;

    for (int j = 0; j < p->d; j++) {
        adrs_t h_adrs;
        adrs_zero(&h_adrs);
        adrs_set_layer(&h_adrs, (uint32_t)j);
        adrs_set_tree(&h_adrs, cur_tree);
        const uint8_t *src_xmss = sig + n + fors_bytes + (size_t)j * xmss_bytes;
        xmss_pk_from_sig(p, cur_leaf, src_xmss, cur_node, pk_seed, &h_adrs, cur_node);
        cur_leaf = (uint32_t)(cur_tree & ((1ULL << p->hp) - 1ULL));
        cur_tree >>= p->hp;
    }
    return ct_memeq(cur_node, pk_root, n);
}

static int build_slh_m_prime(const char *mode, const char *hash_alg,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len,
                             uint8_t **out_buf, size_t *out_len) {
    if (strcmp(mode, "internal") == 0) {
        uint8_t *b = (uint8_t *)malloc(msg_len > 0 ? msg_len : 1u);
        if (!b) return 0;
        if (msg_len > 0) memcpy(b, msg, msg_len);
        *out_buf = b;
        *out_len = msg_len;
        return 1;
    }
    if (ctx_len > 255) return 0;
    if (strcmp(mode, "pure") == 0) {
        size_t tot = 2 + ctx_len + msg_len;
        uint8_t *b = (uint8_t *)malloc(tot);
        if (!b) return 0;
        b[0] = 0x00;
        b[1] = (uint8_t)ctx_len;
        if (ctx_len > 0) memcpy(b + 2, ctx, ctx_len);
        if (msg_len > 0) memcpy(b + 2 + ctx_len, msg, msg_len);
        *out_buf = b;
        *out_len = tot;
        return 1;
    }
    if (strcmp(mode, "prehash") == 0) {
        uint8_t oid_ph[80];
        size_t ph_len = pqc_prehash_oid_and_digest(hash_alg, msg, msg_len, oid_ph);
        if (ph_len == 0) return 0;
        size_t tot = 2 + ctx_len + ph_len;
        uint8_t *b = (uint8_t *)malloc(tot);
        if (!b) return 0;
        b[0] = 0x01;
        b[1] = (uint8_t)ctx_len;
        if (ctx_len > 0) memcpy(b + 2, ctx, ctx_len);
        memcpy(b + 2 + ctx_len, oid_ph, ph_len);
        *out_buf = b;
        *out_len = tot;
        return 1;
    }
    return 0;
}

int slh_dsa_sign_ext(const slh_dsa_params_t *p, const char *mode, const char *hash_alg,
                     const uint8_t *sk, size_t sk_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *addrnd, uint8_t *sig_out) {
    uint8_t *mp = NULL;
    size_t mp_len = 0;
    if (!build_slh_m_prime(mode, hash_alg, msg, msg_len, ctx, ctx_len, &mp, &mp_len)) return 0;
    int rc = slh_dsa_sign_internal(p, sk, sk_len, mp, mp_len, addrnd, sig_out);
    free(mp);
    return rc;
}

int slh_dsa_verify_ext(const slh_dsa_params_t *p, const char *mode, const char *hash_alg,
                       const uint8_t *pk, size_t pk_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *sig, size_t sig_len) {
    uint8_t *mp = NULL;
    size_t mp_len = 0;
    if (!build_slh_m_prime(mode, hash_alg, msg, msg_len, ctx, ctx_len, &mp, &mp_len)) return 0;
    int rc = slh_dsa_verify_internal(p, pk, pk_len, mp, mp_len, sig, sig_len);
    free(mp);
    return rc;
}
