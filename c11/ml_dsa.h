/*
 * ml_dsa.h — Self-contained NIST FIPS 204 (ML-DSA-44 / 65 / 87) implementation
 */
#ifndef PQ_VERIFY_ML_DSA_H
#define PQ_VERIFY_ML_DSA_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int k;
    int l;
    int eta;
    int tau;
    int32_t beta;
    int32_t gamma1;
    int32_t gamma2;
    int omega;
    size_t c_tilde_bytes;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
} ml_dsa_params_t;

const ml_dsa_params_t *ml_dsa_get_params(const char *name);

int ml_dsa_keygen_internal(const ml_dsa_params_t *p, const uint8_t xi[32],
                           uint8_t *pk_out, uint8_t *sk_out);

int ml_dsa_sign_mu(const ml_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                   const uint8_t mu[64], const uint8_t rnd[32], uint8_t *sig_out);

int ml_dsa_sign_internal(const ml_dsa_params_t *p, const uint8_t *sk, size_t sk_len,
                         const uint8_t *m_prime, size_t m_prime_len,
                         const uint8_t rnd[32], uint8_t *sig_out);

int ml_dsa_sign_ext(const ml_dsa_params_t *p, const char *mode, const char *hash_alg,
                    const uint8_t *sk, size_t sk_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t rnd[32], uint8_t *sig_out);

int ml_dsa_verify_mu(const ml_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                     const uint8_t mu[64], const uint8_t *sig, size_t sig_len);

int ml_dsa_verify_internal(const ml_dsa_params_t *p, const uint8_t *pk, size_t pk_len,
                           const uint8_t *m_prime, size_t m_prime_len,
                           const uint8_t *sig, size_t sig_len);

int ml_dsa_verify_ext(const ml_dsa_params_t *p, const char *mode, const char *hash_alg,
                      const uint8_t *pk, size_t pk_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *sig, size_t sig_len);

#endif /* PQ_VERIFY_ML_DSA_H */
