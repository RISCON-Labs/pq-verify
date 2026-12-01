/*
 * proof_ml_dsa_arith.c — CBMC formal verification harness for FIPS 204 ML-DSA
 * modular decomposition, rounding, hint application, and centering in ../ml_dsa.c.
 */
#include <stdint.h>
#include "../ml_dsa.c"

extern int32_t nondet_i32(void);
extern int nondet_int(void);

int main(void) {
    int32_t r = nondet_i32();
    __CPROVER_assume(r >= 0 && r < MLDSA_Q);

    /* 1. center_q & iabs32: exact range and zero signed overflow */
    int32_t c = center_q(r);
    __CPROVER_assert(c >= -(MLDSA_Q - 1) / 2 && c <= (MLDSA_Q - 1) / 2, "center_q within [-(q-1)/2, (q-1)/2]");
    int32_t ac = iabs32(c);
    __CPROVER_assert(ac >= 0 && ac <= (MLDSA_Q - 1) / 2, "iabs32(center_q) non-negative and bounded");
    __CPROVER_assert(mod_q(c) == r, "center_q congruent to r mod q");

    /* 2. power2round (FIPS 204 Algorithm 35) */
    int32_t p1 = 0, p0 = 0;
    power2round(r, &p1, &p0);
    __CPROVER_assert(p0 > -(1 << (MLDSA_D - 1)) && p0 <= (1 << (MLDSA_D - 1)), "power2round r0 in (-2^12, 2^12]");
    __CPROVER_assert(p1 >= 0 && p1 <= 1023, "power2round r1 fits in 10 bits");
    __CPROVER_assert((((int64_t)p1) << MLDSA_D) + (int64_t)p0 == (int64_t)r, "power2round exact reconstruction");

    /* 3. decompose & use_hint (FIPS 204 Algorithms 36 & 40) for both gamma2 sets */
    int g_sel = nondet_int();
    int32_t gamma2 = (g_sel & 1) ? 95232 : 261888;
    int32_t m = (MLDSA_Q - 1) / (2 * gamma2);

    int32_t d1 = 0, d0 = 0;
    decompose(r, gamma2, &d1, &d0);
    __CPROVER_assert(d1 >= 0 && d1 < m, "decompose r1 in [0, m-1]");
    __CPROVER_assert(d0 >= -gamma2 && d0 <= gamma2, "decompose r0 in [-gamma2, gamma2]");
#ifdef FAULT_INJECT_DECOMPOSE
    /* Negative control: omit mod_q on reconstruction; fails at the r - rem == q - 1 boundary (exit 10). */
    __CPROVER_assert((int64_t)d1 * 2LL * (int64_t)gamma2 + (int64_t)d0 == (int64_t)r,
                     "injected fault: non-modular reconstruction fails at wraparound");
#else
    __CPROVER_assert(mod_q((int64_t)d1 * 2LL * (int64_t)gamma2 + (int64_t)d0) == r,
                     "decompose exact modular reconstruction");
#endif

    int32_t u0 = use_hint(0, r, gamma2);
    int32_t u1 = use_hint(1, r, gamma2);
    __CPROVER_assert(u0 == d1 && u0 >= 0 && u0 < m, "use_hint(0) returns r1 in [0, m-1]");
    __CPROVER_assert(u1 >= 0 && u1 < m, "use_hint(1) stays in [0, m-1]");

    return 0;
}
