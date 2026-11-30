/*
 * ml_kem.h — Self-contained NIST FIPS 203 (ML-KEM-512 / 768 / 1024) implementation
 */
#ifndef PQ_VERIFY_ML_KEM_H
#define PQ_VERIFY_ML_KEM_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int k;
    int eta1;
    int eta2;
    int du;
    int dv;
    size_t ek_bytes;
    size_t dk_bytes;
    size_t ct_bytes;
} ml_kem_params_t;

const ml_kem_params_t *ml_kem_get_params(const char *name);

int ml_kem_ek_check(const ml_kem_params_t *p, const uint8_t *ek, size_t ek_len);
int ml_kem_dk_check(const ml_kem_params_t *p, const uint8_t *dk, size_t dk_len);

int ml_kem_keygen_internal(const ml_kem_params_t *p, const uint8_t d[32], const uint8_t z[32],
                           uint8_t *ek_out, uint8_t *dk_out);

int ml_kem_encaps_internal(const ml_kem_params_t *p, const uint8_t *ek, size_t ek_len,
                           const uint8_t m[32], uint8_t *ct_out, uint8_t k_out[32]);

int ml_kem_decaps_internal(const ml_kem_params_t *p, const uint8_t *dk, size_t dk_len,
                           const uint8_t *ct, size_t ct_len, uint8_t k_out[32]);

#endif /* PQ_VERIFY_ML_KEM_H */
