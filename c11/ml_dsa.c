/*
 * ml_dsa.c — Self-contained NIST FIPS 204 Module-Lattice-Based Digital Signature Standard
 */
#include "ml_dsa.h"
#include "hash.h"
#include <stdlib.h>
#include <string.h>

#define MLDSA_Q 8380417
#define MLDSA_D 13

static const ml_dsa_params_t ML_DSA_PARAMS[3] = {
    { "ML-DSA-44", 4, 4, 2, 39,  78, 131072,  95232, 80, 32, 1312, 2560, 2420 },
    { "ML-DSA-65", 6, 5, 4, 49, 196, 524288, 261888, 55, 48, 1952, 4032, 3309 },
    { "ML-DSA-87", 8, 7, 2, 60, 120, 524288, 261888, 75, 64, 2592, 4896, 4627 }
};

const ml_dsa_params_t *ml_dsa_get_params(const char *name) {
    for (int i = 0; i < 3; i++) {
        if (strcmp(ML_DSA_PARAMS[i].name, name) == 0) return &ML_DSA_PARAMS[i];
    }
    return NULL;
}

typedef struct {
    int32_t c[256];
} dsa_poly_t;

static inline int32_t mod_q(int64_t x) {
    int64_t r = x % MLDSA_Q;
    if (r < 0) r += MLDSA_Q;
    return (int32_t)r;
}

static inline int32_t center_q(int32_t x) {
    int32_t r = mod_q(x);
    if (r > (MLDSA_Q - 1) / 2) r -= MLDSA_Q;
    return r;
}

static inline int32_t iabs32(int32_t x) {
    return x < 0 ? -x : x;
}

static unsigned bitrev8(unsigned x) {
    unsigned r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

static int32_t dsa_zetas[256];
static int dsa_tables_ready = 0;

static void init_dsa_tables(void) {
    if (dsa_tables_ready) return;
    int64_t pows[256];
    pows[0] = 1;
    for (int i = 1; i < 256; i++) {
        pows[i] = (pows[i - 1] * 1753LL) % MLDSA_Q;
    }
    for (unsigned i = 0; i < 256; i++) {
        dsa_zetas[i] = (int32_t)pows[bitrev8(i)];
    }
    dsa_tables_ready = 1;
}

static void dsa_ntt(dsa_poly_t *w) {
    init_dsa_tables();
    int m = 0;
    for (int len = 128; len >= 1; len >>= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t zeta = dsa_zetas[++m];
            for (int j = start; j < start + len; j++) {
                int32_t t = (int32_t)((zeta * w->c[j + len]) % MLDSA_Q);
                int32_t u = w->c[j];
                w->c[j + len] = u >= t ? (u - t) : (u + MLDSA_Q - t);
                int32_t s = u + t;
                w->c[j] = s >= MLDSA_Q ? (s - MLDSA_Q) : s;
            }
        }
    }
}

static void dsa_invntt(dsa_poly_t *w) {
    init_dsa_tables();
    int m = 256;
    for (int len = 1; len < 256; len <<= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t zeta = dsa_zetas[--m];
            for (int j = start; j < start + len; j++) {
                int32_t t = w->c[j];
                int32_t v = w->c[j + len];
                int32_t sum = t + v;
                w->c[j] = sum >= MLDSA_Q ? (sum - MLDSA_Q) : sum;
                /* (-zeta) * (t - v) == zeta * (v - t) mod q */
                int32_t diff = v >= t ? (v - t) : (v + MLDSA_Q - t);
                w->c[j + len] = (int32_t)((zeta * diff) % MLDSA_Q);
            }
        }
    }
    for (int j = 0; j < 256; j++) {
        w->c[j] = (int32_t)(((int64_t)w->c[j] * 8347681LL) % MLDSA_Q);
    }
}

static void dsa_pointwise_acc(dsa_poly_t *acc, const dsa_poly_t *a, const dsa_poly_t *b, int init_zero) {
    for (int i = 0; i < 256; i++) {
        int32_t p = (int32_t)(((int64_t)a->c[i] * b->c[i]) % MLDSA_Q);
        if (init_zero) {
            acc->c[i] = p;
        } else {
            int32_t s = acc->c[i] + p;
            acc->c[i] = s >= MLDSA_Q ? (s - MLDSA_Q) : s;
        }
    }
}

static void dsa_poly_add(dsa_poly_t *r, const dsa_poly_t *a, const dsa_poly_t *b) {
    for (int i = 0; i < 256; i++) r->c[i] = mod_q((int64_t)a->c[i] + b->c[i]);
}

static void dsa_poly_sub(dsa_poly_t *r, const dsa_poly_t *a, const dsa_poly_t *b) {
    for (int i = 0; i < 256; i++) r->c[i] = mod_q((int64_t)a->c[i] - b->c[i]);
}

static int32_t poly_inf_norm(const dsa_poly_t *a) {
    int32_t mx = 0;
    for (int i = 0; i < 256; i++) {
        int32_t v = iabs32(center_q(a->c[i]));
        if (v > mx) mx = v;
    }
    return mx;
}

static void power2round(int32_t r, int32_t *r1, int32_t *r0) {
    int32_t rp = mod_q(r);
    int32_t rem = rp & ((1 << MLDSA_D) - 1);
    if (rem > (1 << (MLDSA_D - 1))) rem -= (1 << MLDSA_D);
    *r0 = rem;
    *r1 = (rp - rem) >> MLDSA_D;
}

static void decompose(int32_t r, int32_t gamma2, int32_t *r1, int32_t *r0) {
    int32_t rp = mod_q(r);
    int32_t two_g2 = 2 * gamma2;
    int32_t rem = rp % two_g2;
    if (rem > gamma2) rem -= two_g2;
    if (rp - rem == MLDSA_Q - 1) {
        *r1 = 0;
        *r0 = rem - 1;
    } else {
        *r1 = (rp - rem) / two_g2;
        *r0 = rem;
    }
}

static int32_t high_bits(int32_t r, int32_t gamma2) {
    int32_t r1, r0;
    decompose(r, gamma2, &r1, &r0);
    return r1;
}

static int32_t low_bits(int32_t r, int32_t gamma2) {
    int32_t r1, r0;
    decompose(r, gamma2, &r1, &r0);
    return r0;
}

static int32_t make_hint(int32_t z, int32_t r, int32_t gamma2) {
    int32_t r1 = high_bits(r, gamma2);
    int32_t v1 = high_bits(mod_q((int64_t)r + z), gamma2);
    return r1 != v1 ? 1 : 0;
}

static int32_t use_hint(int32_t h, int32_t r, int32_t gamma2) {
    int32_t m = (MLDSA_Q - 1) / (2 * gamma2);
    int32_t r1, r0;
    decompose(r, gamma2, &r1, &r0);
    if (h == 1) {
        if (r0 > 0) return (r1 + 1) % m;
        return (r1 + m - 1) % m;
    }
    return r1;
}

/* Bit packing helpers (FIPS 204 Algorithms 16-19) */
static void simple_bit_pack(const dsa_poly_t *w, int bits, uint8_t *out) {
    size_t bytes = 32u * (size_t)bits;
    memset(out, 0, bytes);
    size_t bit_idx = 0;
    for (int i = 0; i < 256; i++) {
        uint32_t v = (uint32_t)w->c[i];
        for (int b = 0; b < bits; b++) {
            out[bit_idx >> 3] |= (uint8_t)(((v >> b) & 1u) << (bit_idx & 7u));
            bit_idx++;
        }
    }
}

static void simple_bit_unpack(const uint8_t *in, int bits, dsa_poly_t *w) {
    size_t bit_idx = 0;
    for (int i = 0; i < 256; i++) {
        uint32_t v = 0;
        for (int b = 0; b < bits; b++) {
            v |= ((uint32_t)((in[bit_idx >> 3] >> (bit_idx & 7u)) & 1u)) << b;
            bit_idx++;
        }
        w->c[i] = (int32_t)v;
    }
}

static void bit_pack(const dsa_poly_t *w, int32_t b_bound, int bits, uint8_t *out) {
    dsa_poly_t tmp;
    for (int i = 0; i < 256; i++) {
        int32_t centered = center_q(w->c[i]);
        tmp.c[i] = b_bound - centered;
    }
    simple_bit_pack(&tmp, bits, out);
}

static int bit_unpack(const uint8_t *in, int32_t a_bound, int32_t b_bound, int bits, dsa_poly_t *w) {
    dsa_poly_t tmp;
    simple_bit_unpack(in, bits, &tmp);
    int32_t max_z = a_bound + b_bound;
    for (int i = 0; i < 256; i++) {
        if (tmp.c[i] > max_z) return 0; /* Reject out-of-range coefficients */
        w->c[i] = mod_q((int64_t)b_bound - tmp.c[i]);
    }
    return 1;
}

static int eta_bits(int eta) { return eta == 2 ? 3 : 4; }
static int gamma1_bits(int32_t gamma1) { return gamma1 == 131072 ? 18 : 20; }
static int w1_bits(int32_t gamma2) { return gamma2 == 95232 ? 6 : 4; }

static void rej_ntt_poly(const uint8_t rho[32], uint8_t s, uint8_t r, dsa_poly_t *a) {
    uint8_t in[34];
    memcpy(in, rho, 32);
    in[32] = s;
    in[33] = r;
    keccak_ctx_t xof;
    keccak_init(&xof, 168, 0x1F); /* SHAKE128 */
    keccak_absorb(&xof, in, 34);
    keccak_finalize(&xof);
    int j = 0;
    while (j < 256) {
        uint8_t b[3];
        keccak_squeeze(&xof, b, 3);
        uint32_t v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)(b[2] & 0x7Fu) << 16);
        if (v < MLDSA_Q) a->c[j++] = (int32_t)v;
    }
}

static void rej_bounded_poly(const uint8_t rho_p[64], uint16_t nonce, int eta, dsa_poly_t *a) {
    uint8_t in[66];
    memcpy(in, rho_p, 64);
    in[64] = (uint8_t)(nonce & 0xFFu);
    in[65] = (uint8_t)(nonce >> 8);
    keccak_ctx_t xof;
    keccak_init(&xof, 136, 0x1F); /* SHAKE256 */
    keccak_absorb(&xof, in, 66);
    keccak_finalize(&xof);
    int j = 0;
    while (j < 256) {
        uint8_t z;
        keccak_squeeze(&xof, &z, 1);
        uint8_t z0 = z & 0x0Fu;
        uint8_t z1 = z >> 4;
        if (eta == 2) {
            if (z0 < 15) a->c[j++] = mod_q(2 - (int32_t)(z0 % 5));
            if (z1 < 15 && j < 256) a->c[j++] = mod_q(2 - (int32_t)(z1 % 5));
        } else {
            if (z0 < 9) a->c[j++] = mod_q(4 - (int32_t)z0);
            if (z1 < 9 && j < 256) a->c[j++] = mod_q(4 - (int32_t)z1);
        }
    }
}

static void expand_mask_poly(const uint8_t rho_pp[64], uint16_t mu_idx, int32_t gamma1, dsa_poly_t *y) {
    uint8_t in[66];
    memcpy(in, rho_pp, 64);
    in[64] = (uint8_t)(mu_idx & 0xFFu);
    in[65] = (uint8_t)(mu_idx >> 8);
    int bits = gamma1_bits(gamma1);
    uint8_t buf[640];
    shake256(in, 66, buf, 32u * (size_t)bits);
    bit_unpack(buf, gamma1 - 1, gamma1, bits, y);
}

static void sample_in_ball(const uint8_t *c_tilde, size_t c_len, int tau, dsa_poly_t *c) {
    memset(c->c, 0, sizeof(c->c));
    keccak_ctx_t xof;
    keccak_init(&xof, 136, 0x1F); /* SHAKE256 */
    keccak_absorb(&xof, c_tilde, c_len);
    keccak_finalize(&xof);
    uint8_t s[8];
    keccak_squeeze(&xof, s, 8);
    int sign_idx = 0;
    for (int i = 256 - tau; i < 256; i++) {
        uint8_t j;
        do {
            keccak_squeeze(&xof, &j, 1);
        } while ((int)j > i);
        c->c[i] = c->c[j];
        int bit = (s[sign_idx >> 3] >> (sign_idx & 7)) & 1;
        sign_idx++;
        c->c[j] = bit ? (MLDSA_Q - 1) : 1;
    }
}

static void pk_encode(const ml_dsa_params_t *p, const uint8_t rho[32], const dsa_poly_t *t1, uint8_t *pk) {
    memcpy(pk, rho, 32);
    for (int i = 0; i < p->k; i++) {
        simple_bit_pack(&t1[i], 10, pk + 32 + 320 * i);
    }
}

static void pk_decode(const ml_dsa_params_t *p, const uint8_t *pk, uint8_t rho[32], dsa_poly_t *t1) {
    memcpy(rho, pk, 32);
    for (int i = 0; i < p->k; i++) {
        simple_bit_unpack(pk + 32 + 320 * i, 10, &t1[i]);
    }
}

static void sk_encode(const ml_dsa_params_t *p, const uint8_t rho[32], const uint8_t K[32], const uint8_t tr[64],
                      const dsa_poly_t *s1, const dsa_poly_t *s2, const dsa_poly_t *t0, uint8_t *sk) {
    size_t off = 0;
    memcpy(sk + off, rho, 32); off += 32;
    memcpy(sk + off, K, 32); off += 32;
    memcpy(sk + off, tr, 64); off += 64;
    int eb = eta_bits(p->eta);
    size_t ebytes = 32u * (size_t)eb;
    for (int i = 0; i < p->l; i++) { bit_pack(&s1[i], p->eta, eb, sk + off); off += ebytes; }
    for (int i = 0; i < p->k; i++) { bit_pack(&s2[i], p->eta, eb, sk + off); off += ebytes; }
    for (int i = 0; i < p->k; i++) { bit_pack(&t0[i], (1 << (MLDSA_D - 1)), MLDSA_D, sk + off); off += 416; }
}

static int sk_decode(const ml_dsa_params_t *p, const uint8_t *sk, uint8_t rho[32], uint8_t K[32], uint8_t tr[64],
                     dsa_poly_t *s1, dsa_poly_t *s2, dsa_poly_t *t0) {
    size_t off = 0;
    memcpy(rho, sk + off, 32); off += 32;
    memcpy(K, sk + off, 32); off += 32;
    memcpy(tr, sk + off, 64); off += 64;
    int eb = eta_bits(p->eta);
    size_t ebytes = 32u * (size_t)eb;
    for (int i = 0; i < p->l; i++) {
        if (!bit_unpack(sk + off, p->eta, p->eta, eb, &s1[i])) return 0;
        off += ebytes;
    }
    for (int i = 0; i < p->k; i++) {
        if (!bit_unpack(sk + off, p->eta, p->eta, eb, &s2[i])) return 0;
        off += ebytes;
    }
    for (int i = 0; i < p->k; i++) {
        if (!bit_unpack(sk + off, (1 << (MLDSA_D - 1)) - 1, (1 << (MLDSA_D - 1)), MLDSA_D, &t0[i])) return 0;
        off += 416;
    }
    return 1;
}

static void sig_encode(const ml_dsa_params_t *p, const uint8_t *c_tilde, const dsa_poly_t *z,
                       const dsa_poly_t *h, uint8_t *sig) {
    size_t off = 0;
    memcpy(sig, c_tilde, p->c_tilde_bytes);
    off += p->c_tilde_bytes;
    int gbits = gamma1_bits(p->gamma1);
    size_t gbytes = 32u * (size_t)gbits;
    for (int i = 0; i < p->l; i++) {
        bit_pack(&z[i], p->gamma1, gbits, sig + off);
        off += gbytes;
    }
    uint8_t *y = sig + off;
    memset(y, 0, (size_t)(p->omega + p->k));
    int idx = 0;
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < 256; j++) {
            if (h[i].c[j] != 0) y[idx++] = (uint8_t)j;
        }
        y[p->omega + i] = (uint8_t)idx;
    }
}

static int decode_hints(const ml_dsa_params_t *p, const uint8_t *y, dsa_poly_t *h) {
    static const dsa_poly_t ZERO_POLY = {{0}};
    int idx = 0;
    for (int i = 0; i < p->k; i++) {
        h[i] = ZERO_POLY;
        int limit = y[p->omega + i];
        if (limit < idx || limit > p->omega) return 0;
        int first = idx;
        while (idx < limit) {
            if (idx > first && y[idx] <= y[idx - 1]) return 0;
            h[i].c[y[idx]] = 1;
            idx++;
        }
    }
    for (int i = idx; i < p->omega; i++) {
        if (y[i] != 0) return 0;
    }
    return 1;
}

static int sig_decode(const ml_dsa_params_t *p, const uint8_t *sig, uint8_t *c_tilde,
                      dsa_poly_t *z, dsa_poly_t *h) {
    size_t off = 0;
    memcpy(c_tilde, sig, p->c_tilde_bytes);
    off += p->c_tilde_bytes;
    int gbits = gamma1_bits(p->gamma1);
    size_t gbytes = 32u * (size_t)gbits;
    for (int i = 0; i < p->l; i++) {
        if (!bit_unpack(sig + off, p->gamma1 - 1, p->gamma1, gbits, &z[i])) return 0;
        off += gbytes;
    }
    return decode_hints(p, sig + off, h);
}

int ml_dsa_keygen_internal(const ml_dsa_params_t *p, const uint8_t xi[32],
                           uint8_t *pk_out, uint8_t *sk_out) {
    if (!p) return 0;
    uint8_t seed_in[34], seed_out[128];
    memcpy(seed_in, xi, 32);
    seed_in[32] = (uint8_t)p->k;
    seed_in[33] = (uint8_t)p->l;
    shake256(seed_in, 34, seed_out, 128);
    const uint8_t *rho = seed_out;
    const uint8_t *rho_p = seed_out + 32;
    const uint8_t *K = seed_out + 96;

    dsa_poly_t A[8][7], s1[7], s1_hat[7], s2[8], t[8], t1[8], t0[8];
    for (int r = 0; r < p->k; r++) {
        for (int s = 0; s < p->l; s++) {
            rej_ntt_poly(rho, (uint8_t)s, (uint8_t)r, &A[r][s]);
        }
    }
    for (int i = 0; i < p->l; i++) {
        rej_bounded_poly(rho_p, (uint16_t)i, p->eta, &s1[i]);
        s1_hat[i] = s1[i];
        dsa_ntt(&s1_hat[i]);
    }
    for (int i = 0; i < p->k; i++) {
        rej_bounded_poly(rho_p, (uint16_t)(p->l + i), p->eta, &s2[i]);
    }
    for (int r = 0; r < p->k; r++) {
        for (int s = 0; s < p->l; s++) {
            dsa_pointwise_acc(&t[r], &A[r][s], &s1_hat[s], s == 0);
        }
        dsa_invntt(&t[r]);
        dsa_poly_add(&t[r], &t[r], &s2[r]);
        for (int j = 0; j < 256; j++) {
            int32_t r1, r0;
            power2round(t[r].c[j], &r1, &r0);
            t1[r].c[j] = r1;
            t0[r].c[j] = mod_q(r0);
        }
    }
    pk_encode(p, rho, t1, pk_out);
    uint8_t tr[64];
    shake256(pk_out, p->pk_bytes, tr, 64);
    sk_encode(p, rho, K, tr, s1, s2, t0, sk_out);
    return 1;
}

int ml_dsa_sign_mu(const ml_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                   const uint8_t mu[64], const uint8_t rnd[32], uint8_t *sig_out) {
    if (!p || !sk || sk_len != p->sk_bytes) return 0;
    uint8_t rho[32], K[32], tr[64];
    dsa_poly_t s1[7], s2[8], t0[8];
    if (!sk_decode(p, sk, rho, K, tr, s1, s2, t0)) return 0;

    dsa_poly_t A[8][7];
    for (int r = 0; r < p->k; r++) {
        for (int s = 0; s < p->l; s++) {
            rej_ntt_poly(rho, (uint8_t)s, (uint8_t)r, &A[r][s]);
        }
    }
    for (int i = 0; i < p->l; i++) dsa_ntt(&s1[i]);
    for (int i = 0; i < p->k; i++) { dsa_ntt(&s2[i]); dsa_ntt(&t0[i]); }

    uint8_t rhopp_in[128], rho_pp[64];
    memcpy(rhopp_in, K, 32);
    memcpy(rhopp_in + 32, rnd, 32);
    memcpy(rhopp_in + 64, mu, 64);
    shake256(rhopp_in, 128, rho_pp, 64);

    int wbits = w1_bits(p->gamma2);
    size_t wpoly_bytes = 32u * (size_t)wbits;
    uint16_t kappa = 0;

    for (;;) {
        dsa_poly_t y[7], y_hat[7], w[8], w1[8];
        for (int i = 0; i < p->l; i++) {
            expand_mask_poly(rho_pp, (uint16_t)(kappa + i), p->gamma1, &y[i]);
            y_hat[i] = y[i];
            dsa_ntt(&y_hat[i]);
        }
        kappa = (uint16_t)(kappa + p->l);

        uint8_t w1_enc[8 * 192];
        for (int r = 0; r < p->k; r++) {
            for (int s = 0; s < p->l; s++) {
                dsa_pointwise_acc(&w[r], &A[r][s], &y_hat[s], s == 0);
            }
            dsa_invntt(&w[r]);
            for (int j = 0; j < 256; j++) w1[r].c[j] = high_bits(w[r].c[j], p->gamma2);
            simple_bit_pack(&w1[r], wbits, w1_enc + wpoly_bytes * (size_t)r);
        }

        uint8_t c_tilde[64];
        keccak_ctx_t hctx;
        keccak_init(&hctx, 136, 0x1F);
        keccak_absorb(&hctx, mu, 64);
        keccak_absorb(&hctx, w1_enc, wpoly_bytes * (size_t)p->k);
        keccak_squeeze(&hctx, c_tilde, p->c_tilde_bytes);

        dsa_poly_t c_hat;
        sample_in_ball(c_tilde, p->c_tilde_bytes, p->tau, &c_hat);
        dsa_ntt(&c_hat);

        dsa_poly_t z[7], cs2[8], r0_poly[8];
        int reject = 0;
        for (int i = 0; i < p->l; i++) {
            dsa_poly_t cs1;
            dsa_pointwise_acc(&cs1, &c_hat, &s1[i], 1);
            dsa_invntt(&cs1);
            dsa_poly_add(&z[i], &y[i], &cs1);
            if (poly_inf_norm(&z[i]) >= p->gamma1 - p->beta) reject = 1;
        }
        if (reject) continue;

        for (int i = 0; i < p->k; i++) {
            dsa_pointwise_acc(&cs2[i], &c_hat, &s2[i], 1);
            dsa_invntt(&cs2[i]);
            dsa_poly_t w_minus_cs2;
            dsa_poly_sub(&w_minus_cs2, &w[i], &cs2[i]);
            for (int j = 0; j < 256; j++) {
                r0_poly[i].c[j] = mod_q(low_bits(w_minus_cs2.c[j], p->gamma2));
            }
            if (poly_inf_norm(&r0_poly[i]) >= p->gamma2 - p->beta) reject = 1;
        }
        if (reject) continue;

        dsa_poly_t h[8];
        int total_ones = 0;
        for (int i = 0; i < p->k; i++) {
            dsa_poly_t ct0;
            dsa_pointwise_acc(&ct0, &c_hat, &t0[i], 1);
            dsa_invntt(&ct0);
            if (poly_inf_norm(&ct0) >= p->gamma2) { reject = 1; break; }
            dsa_poly_t neg_ct0, w_cs2_ct0;
            for (int j = 0; j < 256; j++) neg_ct0.c[j] = mod_q(-ct0.c[j]);
            dsa_poly_sub(&w_cs2_ct0, &w[i], &cs2[i]);
            dsa_poly_add(&w_cs2_ct0, &w_cs2_ct0, &ct0);
            for (int j = 0; j < 256; j++) {
                h[i].c[j] = make_hint(neg_ct0.c[j], w_cs2_ct0.c[j], p->gamma2);
                total_ones += h[i].c[j];
            }
        }
        if (reject || total_ones > p->omega) continue;

        sig_encode(p, c_tilde, z, h, sig_out);
        return 1;
    }
}

int ml_dsa_sign_internal(const ml_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                         const uint8_t *m_prime, size_t m_prime_len,
                         const uint8_t rnd[32], uint8_t *sig_out) {
    if (!p || !sk || sk_len != p->sk_bytes) return 0;
    const uint8_t *tr = sk + 64;
    uint8_t mu[64];
    keccak_ctx_t kctx;
    keccak_init(&kctx, 136, 0x1F);
    keccak_absorb(&kctx, tr, 64);
    if (m_prime_len > 0) keccak_absorb(&kctx, m_prime, m_prime_len);
    keccak_squeeze(&kctx, mu, 64);
    return ml_dsa_sign_mu(p, sk, sk_len, mu, rnd, sig_out);
}

static int build_m_prime(const char *mode, const char *hash_alg,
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

int ml_dsa_sign_ext(const ml_dsa_params_t *p, const char *mode, const char *hash_alg,
                    const uint8_t *sk, size_t sk_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t rnd[32], uint8_t *sig_out) {
    if (strcmp(mode, "internal_mu") == 0) {
        if (msg_len != 64) return 0;
        return ml_dsa_sign_mu(p, sk, sk_len, msg, rnd, sig_out);
    }
    uint8_t *mp = NULL;
    size_t mp_len = 0;
    if (!build_m_prime(mode, hash_alg, msg, msg_len, ctx, ctx_len, &mp, &mp_len)) return 0;
    int rc = ml_dsa_sign_internal(p, sk, sk_len, mp, mp_len, rnd, sig_out);
    free(mp);
    return rc;
}

int ml_dsa_verify_mu(const ml_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                     const uint8_t mu[64], const uint8_t *sig, size_t sig_len) {
    if (!p || !pk || !sig || pk_len != p->pk_bytes || sig_len != p->sig_bytes) return 0;
    uint8_t rho[32], c_tilde[64];
    dsa_poly_t t1[8], z[7], h[8];
    pk_decode(p, pk, rho, t1);
    if (!sig_decode(p, sig, c_tilde, z, h)) return 0;

    for (int i = 0; i < p->l; i++) {
        if (poly_inf_norm(&z[i]) >= p->gamma1 - p->beta) return 0;
    }

    dsa_poly_t A[8][7];
    for (int r = 0; r < p->k; r++) {
        for (int s = 0; s < p->l; s++) {
            rej_ntt_poly(rho, (uint8_t)s, (uint8_t)r, &A[r][s]);
        }
    }

    dsa_poly_t c_hat;
    sample_in_ball(c_tilde, p->c_tilde_bytes, p->tau, &c_hat);
    dsa_ntt(&c_hat);

    for (int i = 0; i < p->l; i++) dsa_ntt(&z[i]);

    int wbits = w1_bits(p->gamma2);
    size_t wpoly_bytes = 32u * (size_t)wbits;
    uint8_t w1_enc[8 * 192];

    for (int r = 0; r < p->k; r++) {
        dsa_poly_t az, t1_2d, ct1, w_approx, w1_p;
        for (int s = 0; s < p->l; s++) {
            dsa_pointwise_acc(&az, &A[r][s], &z[s], s == 0);
        }
        for (int j = 0; j < 256; j++) {
            t1_2d.c[j] = mod_q((int64_t)t1[r].c[j] * (1 << MLDSA_D));
        }
        dsa_ntt(&t1_2d);
        dsa_pointwise_acc(&ct1, &c_hat, &t1_2d, 1);
        dsa_poly_sub(&w_approx, &az, &ct1);
        dsa_invntt(&w_approx);
        for (int j = 0; j < 256; j++) {
            w1_p.c[j] = use_hint(h[r].c[j], w_approx.c[j], p->gamma2);
        }
        simple_bit_pack(&w1_p, wbits, w1_enc + wpoly_bytes * (size_t)r);
    }

    uint8_t c_tilde_p[64];
    keccak_ctx_t hctx;
    keccak_init(&hctx, 136, 0x1F);
    keccak_absorb(&hctx, mu, 64);
    keccak_absorb(&hctx, w1_enc, wpoly_bytes * (size_t)p->k);
    keccak_squeeze(&hctx, c_tilde_p, p->c_tilde_bytes);

    return ct_memeq(c_tilde, c_tilde_p, p->c_tilde_bytes);
}

int ml_dsa_verify_internal(const ml_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                           const uint8_t *m_prime, size_t m_prime_len,
                           const uint8_t *sig, size_t sig_len) {
    if (!p || !pk || pk_len != p->pk_bytes) return 0;
    uint8_t tr[64], mu[64];
    shake256(pk, pk_len, tr, 64);
    keccak_ctx_t kctx;
    keccak_init(&kctx, 136, 0x1F);
    keccak_absorb(&kctx, tr, 64);
    if (m_prime_len > 0) keccak_absorb(&kctx, m_prime, m_prime_len);
    keccak_squeeze(&kctx, mu, 64);
    return ml_dsa_verify_mu(p, pk, pk_len, mu, sig, sig_len);
}

int ml_dsa_verify_ext(const ml_dsa_params_t *p, const char *mode, const char *hash_alg,
                      const uint8_t *pk, size_t pk_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *sig, size_t sig_len) {
    if (strcmp(mode, "internal_mu") == 0) {
        if (msg_len != 64) return 0;
        return ml_dsa_verify_mu(p, pk, pk_len, msg, sig, sig_len);
    }
    uint8_t *mp = NULL;
    size_t mp_len = 0;
    if (!build_m_prime(mode, hash_alg, msg, msg_len, ctx, ctx_len, &mp, &mp_len)) return 0;
    int rc = ml_dsa_verify_internal(p, pk, pk_len, mp, mp_len, sig, sig_len);
    free(mp);
    return rc;
}
