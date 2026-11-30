/*
 * slh_dsa.h — Self-contained NIST FIPS 205 (SLH-DSA all 12 parameter sets) implementation
 */
#ifndef PQ_VERIFY_SLH_DSA_H
#define PQ_VERIFY_SLH_DSA_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int is_shake; /* 1 = SHAKE, 0 = SHA2 */
    int n;        /* 16, 24, 32 */
    int h;        /* total hypertree height */
    int d;        /* hypertree layers */
    int hp;       /* h / d */
    int a;        /* FORS tree height */
    int k;        /* FORS trees count */
    int len1;     /* 2 * n */
    int len;      /* 2 * n + 3 */
    int m;        /* message digest bytes */
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
} slh_dsa_params_t;

const slh_dsa_params_t *slh_dsa_get_params(const char *name);

int slh_dsa_keygen_internal(const slh_dsa_params_t *p,
                            const uint8_t *sk_seed, const uint8_t *sk_prf, const uint8_t *pk_seed,
                            uint8_t *pk_out, uint8_t *sk_out);

int slh_dsa_sign_internal(const slh_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                          const uint8_t *m_prime, size_t m_prime_len,
                          const uint8_t *addrnd, uint8_t *sig_out);

int slh_dsa_sign_ext(const slh_dsa_params_t *p, const char *mode, const char *hash_alg,
                     const uint8_t *sk, size_t sk_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *addrnd, uint8_t *sig_out);

int slh_dsa_verify_internal(const slh_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                            const uint8_t *m_prime, size_t m_prime_len,
                            const uint8_t *sig, size_t sig_len);

int slh_dsa_verify_ext(const slh_dsa_params_t *p, const char *mode, const char *hash_alg,
                       const uint8_t *pk, size_t pk_len,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *sig, size_t sig_len);

#endif /* PQ_VERIFY_SLH_DSA_H */
