/*
 * proof_ml_dsa_sig_decode.c — CBMC formal verification harness for ML-DSA
 * hint unpacking (decode_hints) memory safety and structural invariants in ../ml_dsa.c.
 *
 * Strategy:
 * 1. Verify exact FIPS 204 signature layout invariants on all three ML_DSA_PARAMS entries
 *    (ML-DSA-44/65/87) so sig_decode's offset into sig matches omega + k exactly.
 * 2. Symbolically verify decode_hints() over exact-sized buffer y[omega + k] (malloc) and h[4]
 *    for all symbolic k in [1, 4] and omega in [1, 4], exercising every branch, the full uint8_t
 *    [0..255] polynomial index range into h[i].c[256], monotonicity, strict ordering, and zero-padding.
 */
#include <stdint.h>
#include <stdlib.h>
#include "../ml_dsa.c"

extern uint8_t nondet_u8(void);
extern int nondet_int(void);

static void prove_param_table_layout(void) {
    for (int i = 0; i < 3; i++) {
        const ml_dsa_params_t *p = &ML_DSA_PARAMS[i];
        int gbits = gamma1_bits(p->gamma1);
        size_t z_bytes = (size_t)p->l * 32u * (size_t)gbits;
        size_t hint_bytes = (size_t)(p->omega + p->k);
        __CPROVER_assert(p->k >= 1 && p->k <= 8, "k within stack array bound h[8]");
        __CPROVER_assert(p->l >= 1 && p->l <= 7, "l within stack array bound z[7]");
        __CPROVER_assert(p->omega >= 1 && p->omega <= 80, "omega within FIPS 204 bounds");
        __CPROVER_assert(p->c_tilde_bytes + z_bytes + hint_bytes == p->sig_bytes,
                         "sig_decode offset + (omega + k) equals sig_bytes exactly");
    }
}

static void fill_nondet(uint8_t *y, size_t y_len) {
    for (size_t i = 0; i < y_len; i++) {
        y[i] = nondet_u8();
    }
}

int main(void) {
    prove_param_table_layout();

    int k = nondet_int();
    int omega = nondet_int();
    __CPROVER_assume(k >= 1 && k <= 4);
    __CPROVER_assume(omega >= 1 && omega <= 4);

    ml_dsa_params_t p = ML_DSA_PARAMS[0];
    p.k = k;
    p.omega = omega;

#ifdef FAULT_INJECT_HINTS
    /* Negative control: allocate 1 byte too few for y[omega + k].
     * CBMC --bounds-check/--pointer-check must catch the OOB read y[omega + k - 1] (exit 10). */
    size_t y_len = (size_t)(omega + k - 1);
#else
    size_t y_len = (size_t)(omega + k);
#endif

    uint8_t *y = (uint8_t *)malloc(y_len);
    __CPROVER_assume(y != NULL);
    fill_nondet(y, y_len);

    dsa_poly_t h[4];
    int ok = decode_hints(&p, y, h);
    __CPROVER_assert(ok == 0 || ok == 1, "decode_hints returns 0 or 1");

    if (ok) {
        int prev_lim = 0;
        for (int i = 0; i < p.k; i++) {
            int lim = y[p.omega + i];
            __CPROVER_assert(lim >= prev_lim && lim <= p.omega, "hint limits monotonic and <= omega");
            for (int j = prev_lim + 1; j < lim; j++) {
                __CPROVER_assert(y[j] > y[j - 1], "hint indices strictly increasing within polynomial");
            }
            prev_lim = lim;
        }
        for (int i = prev_lim; i < p.omega; i++) {
            __CPROVER_assert(y[i] == 0, "unused hint padding bytes are strictly zero");
        }
    }

    free(y);
    return 0;
}
