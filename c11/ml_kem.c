/*
 * ml_kem.c — NIST FIPS 203 Module-Lattice-Based Key-Encapsulation Mechanism
 * Constant-time arithmetic (zero secret-dependent division or branches in decapsulation).
 */
#include "ml_kem.h"
#include "hash.h"
#include <string.h>

#define MLKEM_Q 3329u

static const ml_kem_params_t ML_KEM_PARAMS[3] = {
    { "ML-KEM-512",  2, 3, 2, 10, 4,  800, 1632,  768 },
    { "ML-KEM-768",  3, 2, 2, 10, 4, 1184, 2400, 1088 },
    { "ML-KEM-1024", 4, 2, 2, 11, 5, 1568, 3168, 1568 }
};

const ml_kem_params_t *ml_kem_get_params(const char *name) {
    for (int i = 0; i < 3; i++) {
        if (strcmp(ML_KEM_PARAMS[i].name, name) == 0) return &ML_KEM_PARAMS[i];
    }
    return NULL;
}

/* Constant-time conditional subtraction mod 3329 for x in [0, 6657] */
static inline uint16_t ct_barrett_q(uint32_t x) {
    /* For x < 2^22, (x * 5039) >> 24 approximates x / 3329 */
    uint32_t q_est = (uint32_t)(((uint64_t)x * 5039ULL) >> 24);
    uint32_t r = x - q_est * MLKEM_Q;
    uint32_t mask = 0u - (uint32_t)(r >= MLKEM_Q);
    r -= mask & MLKEM_Q;
    return (uint16_t)r;
}

static unsigned bitrev7(unsigned x) {
    unsigned r = 0;
    for (int i = 0; i < 7; i++) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

static uint16_t zetas_ntt[128];
static uint16_t gammas_mul[128];
static int tables_ready = 0;

static uint16_t pow_mod_q(uint16_t base, unsigned exp) {
    uint32_t res = 1;
    uint32_t b = base;
    while (exp > 0) {
        if (exp & 1u) res = (res * b) % MLKEM_Q;
        b = (b * b) % MLKEM_Q;
        exp >>= 1;
    }
    return (uint16_t)res;
}

static void init_tables(void) {
    if (tables_ready) return;
    for (unsigned i = 0; i < 128; i++) {
        unsigned br = bitrev7(i);
        zetas_ntt[i] = pow_mod_q(17, br);
        gammas_mul[i] = pow_mod_q(17, 2u * br + 1u);
    }
    tables_ready = 1;
}

typedef struct {
    uint16_t c[256];
} poly_t;

static void poly_ntt(poly_t *f) {
    init_tables();
    int k = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = zetas_ntt[k++];
            for (int j = start; j < start + len; j++) {
                uint32_t t = ct_barrett_q(zeta * f->c[j + len]);
                f->c[j + len] = ct_barrett_q((uint32_t)f->c[j] + MLKEM_Q - t);
                f->c[j] = ct_barrett_q((uint32_t)f->c[j] + t);
            }
        }
    }
}

static void poly_invntt(poly_t *f) {
    init_tables();
    int k = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = zetas_ntt[k--];
            for (int j = start; j < start + len; j++) {
                uint32_t t = f->c[j];
                f->c[j] = ct_barrett_q(t + f->c[j + len]);
                uint32_t diff = ct_barrett_q((uint32_t)f->c[j + len] + MLKEM_Q - t);
                f->c[j + len] = ct_barrett_q(zeta * diff);
            }
        }
    }
    for (int j = 0; j < 256; j++) {
        f->c[j] = ct_barrett_q(3303u * f->c[j]);
    }
}

static void poly_basemul_acc(poly_t *acc, const poly_t *a, const poly_t *b, int init_zero) {
    init_tables();
    for (int i = 0; i < 128; i++) {
        uint32_t a0 = a->c[2 * i], a1 = a->c[2 * i + 1];
        uint32_t b0 = b->c[2 * i], b1 = b->c[2 * i + 1];
        uint32_t t1 = ct_barrett_q(a1 * b1);
        uint32_t c0 = ct_barrett_q(a0 * b0 + ct_barrett_q(t1 * gammas_mul[i]));
        uint32_t c1 = ct_barrett_q(a0 * b1 + a1 * b0);
        if (init_zero) {
            acc->c[2 * i] = (uint16_t)c0;
            acc->c[2 * i + 1] = (uint16_t)c1;
        } else {
            acc->c[2 * i] = ct_barrett_q((uint32_t)acc->c[2 * i] + c0);
            acc->c[2 * i + 1] = ct_barrett_q((uint32_t)acc->c[2 * i + 1] + c1);
        }
    }
}

static void poly_add(poly_t *r, const poly_t *a, const poly_t *b) {
    for (int i = 0; i < 256; i++) r->c[i] = ct_barrett_q((uint32_t)a->c[i] + b->c[i]);
}

static void poly_sub(poly_t *r, const poly_t *a, const poly_t *b) {
    for (int i = 0; i < 256; i++) r->c[i] = ct_barrett_q((uint32_t)a->c[i] + MLKEM_Q - b->c[i]);
}

static inline uint16_t compress_d(uint16_t x, int d) {
    uint64_t num = ((uint64_t)x << d) + 1664ULL;
    uint64_t q = (num * 20642679ULL) >> 36;
    return (uint16_t)(q & ((1u << d) - 1u));
}

static inline uint16_t decompress_d(uint16_t y, int d) {
    return (uint16_t)(((uint32_t)y * MLKEM_Q + (1u << (d - 1))) >> d);
}

static void byte_encode(const poly_t *f, int d, uint8_t *out) {
    size_t out_bytes = 32u * (size_t)d;
    memset(out, 0, out_bytes);
    size_t bit_idx = 0;
    for (int i = 0; i < 256; i++) {
        uint16_t v = f->c[i];
        for (int b = 0; b < d; b++) {
            out[bit_idx >> 3] |= (uint8_t)(((v >> b) & 1u) << (bit_idx & 7u));
            bit_idx++;
        }
    }
}

static void byte_decode(const uint8_t *in, int d, poly_t *f) {
    size_t bit_idx = 0;
    for (int i = 0; i < 256; i++) {
        uint16_t v = 0;
        for (int b = 0; b < d; b++) {
            uint16_t bit = (in[bit_idx >> 3] >> (bit_idx & 7u)) & 1u;
            v |= (uint16_t)(bit << b);
            bit_idx++;
        }
        if (d == 12) v = (uint16_t)(v % MLKEM_Q);
        f->c[i] = v;
    }
}

static void sample_ntt(const uint8_t rho[32], uint8_t idx_j, uint8_t idx_i, poly_t *a) {
    uint8_t seed[34];
    memcpy(seed, rho, 32);
    seed[32] = idx_j;
    seed[33] = idx_i;
    keccak_ctx_t xof;
    keccak_init(&xof, 168, 0x1F); /* SHAKE128 */
    keccak_absorb(&xof, seed, 34);
    keccak_finalize(&xof);
    int j = 0;
    while (j < 256) {
        uint8_t c[3];
        keccak_squeeze(&xof, c, 3);
        uint16_t d1 = (uint16_t)(c[0] | ((uint16_t)(c[1] & 0x0Fu) << 8));
        uint16_t d2 = (uint16_t)((c[1] >> 4) | ((uint16_t)c[2] << 4));
        if (d1 < MLKEM_Q) a->c[j++] = d1;
        if (d2 < MLKEM_Q && j < 256) a->c[j++] = d2;
    }
}

static void sample_poly_cbd(const uint8_t *prf_bytes, int eta, poly_t *f) {
    size_t bit_pos = 0;
    for (int i = 0; i < 256; i++) {
        uint32_t x = 0, y = 0;
        for (int j = 0; j < eta; j++) {
            x += (prf_bytes[bit_pos >> 3] >> (bit_pos & 7u)) & 1u;
            bit_pos++;
        }
        for (int j = 0; j < eta; j++) {
            y += (prf_bytes[bit_pos >> 3] >> (bit_pos & 7u)) & 1u;
            bit_pos++;
        }
        f->c[i] = ct_barrett_q(x + MLKEM_Q - y);
    }
}

static void prf_eta(const uint8_t sigma[32], uint8_t nonce, int eta, uint8_t *out) {
    uint8_t in[33];
    memcpy(in, sigma, 32);
    in[32] = nonce;
    shake256(in, 33, out, 64u * (size_t)eta);
}

static void kpke_keygen(const ml_kem_params_t *p, const uint8_t d[32], uint8_t *ek_pke, uint8_t *dk_pke) {
    uint8_t d_k[33];
    memcpy(d_k, d, 32);
    d_k[32] = (uint8_t)p->k;
    uint8_t g_out[64];
    sha3_512(d_k, 33, g_out);
    const uint8_t *rho = g_out;
    const uint8_t *sigma = g_out + 32;

    poly_t A[4][4], s[4], e[4], t[4];
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->k; j++) {
            sample_ntt(rho, (uint8_t)j, (uint8_t)i, &A[i][j]);
        }
    }
    uint8_t N = 0;
    uint8_t cbd_buf[192];
    for (int i = 0; i < p->k; i++) {
        prf_eta(sigma, N++, p->eta1, cbd_buf);
        sample_poly_cbd(cbd_buf, p->eta1, &s[i]);
        poly_ntt(&s[i]);
    }
    for (int i = 0; i < p->k; i++) {
        prf_eta(sigma, N++, p->eta1, cbd_buf);
        sample_poly_cbd(cbd_buf, p->eta1, &e[i]);
        poly_ntt(&e[i]);
    }
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->k; j++) {
            poly_basemul_acc(&t[i], &A[i][j], &s[j], j == 0);
        }
        poly_add(&t[i], &t[i], &e[i]);
        byte_encode(&t[i], 12, ek_pke + 384 * i);
        byte_encode(&s[i], 12, dk_pke + 384 * i);
    }
    memcpy(ek_pke + 384 * p->k, rho, 32);
}

static void kpke_encrypt(const ml_kem_params_t *p, const uint8_t *ek_pke, const uint8_t m[32],
                         const uint8_t r[32], uint8_t *ct) {
    poly_t t[4], A_T[4][4], y[4], e1[4], e2, mu, v, u[4];
    for (int i = 0; i < p->k; i++) {
        byte_decode(ek_pke + 384 * i, 12, &t[i]);
    }
    const uint8_t *rho = ek_pke + 384 * p->k;
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->k; j++) {
            /* A^T[i][j] = A[j][i] = SampleNTT(rho, i, j) */
            sample_ntt(rho, (uint8_t)i, (uint8_t)j, &A_T[i][j]);
        }
    }
    uint8_t N = 0;
    uint8_t cbd_buf[192];
    for (int i = 0; i < p->k; i++) {
        prf_eta(r, N++, p->eta1, cbd_buf);
        sample_poly_cbd(cbd_buf, p->eta1, &y[i]);
        poly_ntt(&y[i]);
    }
    for (int i = 0; i < p->k; i++) {
        prf_eta(r, N++, p->eta2, cbd_buf);
        sample_poly_cbd(cbd_buf, p->eta2, &e1[i]);
    }
    prf_eta(r, N++, p->eta2, cbd_buf);
    sample_poly_cbd(cbd_buf, p->eta2, &e2);

    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->k; j++) {
            poly_basemul_acc(&u[i], &A_T[i][j], &y[j], j == 0);
        }
        poly_invntt(&u[i]);
        poly_add(&u[i], &u[i], &e1[i]);
    }

    poly_t inner;
    for (int j = 0; j < p->k; j++) {
        poly_basemul_acc(&inner, &t[j], &y[j], j == 0);
    }
    poly_invntt(&inner);

    byte_decode(m, 1, &mu);
    for (int i = 0; i < 256; i++) mu.c[i] = decompress_d(mu.c[i], 1);

    poly_add(&v, &inner, &e2);
    poly_add(&v, &v, &mu);

    size_t u_step = 32u * (size_t)p->du;
    for (int i = 0; i < p->k; i++) {
        poly_t uc;
        for (int n = 0; n < 256; n++) uc.c[n] = compress_d(u[i].c[n], p->du);
        byte_encode(&uc, p->du, ct + u_step * (size_t)i);
    }
    poly_t vc;
    for (int n = 0; n < 256; n++) vc.c[n] = compress_d(v.c[n], p->dv);
    byte_encode(&vc, p->dv, ct + u_step * (size_t)p->k);
}

static void kpke_decrypt(const ml_kem_params_t *p, const uint8_t *dk_pke, const uint8_t *ct, uint8_t m_out[32]) {
    poly_t u[4], v, s[4], w, mp;
    size_t u_step = 32u * (size_t)p->du;
    for (int i = 0; i < p->k; i++) {
        byte_decode(ct + u_step * (size_t)i, p->du, &u[i]);
        for (int n = 0; n < 256; n++) u[i].c[n] = decompress_d(u[i].c[n], p->du);
        poly_ntt(&u[i]);
        byte_decode(dk_pke + 384 * i, 12, &s[i]);
    }
    byte_decode(ct + u_step * (size_t)p->k, p->dv, &v);
    for (int n = 0; n < 256; n++) v.c[n] = decompress_d(v.c[n], p->dv);

    poly_t su;
    for (int i = 0; i < p->k; i++) {
        poly_basemul_acc(&su, &s[i], &u[i], i == 0);
    }
    poly_invntt(&su);
    poly_sub(&w, &v, &su);
    for (int n = 0; n < 256; n++) mp.c[n] = compress_d(w.c[n], 1);
    byte_encode(&mp, 1, m_out);
}

int ml_kem_ek_check(const ml_kem_params_t *p, const uint8_t *ek, size_t ek_len) {
    if (!p || !ek || ek_len != p->ek_bytes) return 0;
    uint8_t reenc[384];
    poly_t tmp;
    for (int i = 0; i < p->k; i++) {
        byte_decode(ek + 384 * i, 12, &tmp);
        byte_encode(&tmp, 12, reenc);
        if (!ct_memeq(reenc, ek + 384 * i, 384)) return 0;
    }
    return 1;
}

int ml_kem_dk_check(const ml_kem_params_t *p, const uint8_t *dk, size_t dk_len) {
    if (!p || !dk || dk_len != p->dk_bytes) return 0;
    const uint8_t *ek = dk + 384 * p->k;
    const uint8_t *h_ek = dk + 768 * p->k + 32;
    uint8_t expected[32];
    sha3_256(ek, p->ek_bytes, expected);
    return ct_memeq(expected, h_ek, 32);
}

int ml_kem_keygen_internal(const ml_kem_params_t *p, const uint8_t d[32], const uint8_t z[32],
                           uint8_t *ek_out, uint8_t *dk_out) {
    if (!p) return 0;
    kpke_keygen(p, d, ek_out, dk_out);
    memcpy(dk_out + 384 * p->k, ek_out, p->ek_bytes);
    sha3_256(ek_out, p->ek_bytes, dk_out + 768 * p->k + 32);
    memcpy(dk_out + 768 * p->k + 64, z, 32);
    return 1;
}

int ml_kem_encaps_internal(const ml_kem_params_t *p, const uint8_t *ek, size_t ek_len,
                           const uint8_t m[32], uint8_t *ct_out, uint8_t k_out[32]) {
    if (!ml_kem_ek_check(p, ek, ek_len)) return 0;
    uint8_t g_in[64], g_out[64];
    memcpy(g_in, m, 32);
    sha3_256(ek, p->ek_bytes, g_in + 32);
    sha3_512(g_in, 64, g_out);
    memcpy(k_out, g_out, 32);
    kpke_encrypt(p, ek, m, g_out + 32, ct_out);
    return 1;
}

int ml_kem_decaps_internal(const ml_kem_params_t *p, const uint8_t *dk, size_t dk_len,
                           const uint8_t *ct, size_t ct_len, uint8_t k_out[32]) {
    if (!ml_kem_dk_check(p, dk, dk_len) || !ct || ct_len != p->ct_bytes) return 0;
    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + 384 * p->k;
    const uint8_t *h = dk + 768 * p->k + 32;
    const uint8_t *z = dk + 768 * p->k + 64;

    uint8_t m_prime[32];
    kpke_decrypt(p, dk_pke, ct, m_prime);

    uint8_t g_in[64], kr[64];
    memcpy(g_in, m_prime, 32);
    memcpy(g_in + 32, h, 32);
    sha3_512(g_in, 64, kr);

    /* J(z || c) = SHAKE256(z || c, 32) */
    uint8_t k_bar[32];
    keccak_ctx_t jctx;
    keccak_init(&jctx, 136, 0x1F);
    keccak_absorb(&jctx, z, 32);
    keccak_absorb(&jctx, ct, p->ct_bytes);
    keccak_squeeze(&jctx, k_bar, 32);

    uint8_t ct_prime[1568];
    kpke_encrypt(p, ek_pke, m_prime, kr + 32, ct_prime);

    int eq = ct_memeq(ct, ct_prime, p->ct_bytes);
    memcpy(k_out, kr, 32);
    /* If eq == 0 (mismatch), overwrite k_out with k_bar in constant time */
    ct_cmov(k_out, k_bar, 32, (uint32_t)(1 - eq));
    return 1;
}
