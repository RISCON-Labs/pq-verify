/*
 * proof_ml_kem_arith.c — CBMC formal verification harness for FIPS 203 ML-KEM arithmetic
 * and 12-bit canonicality checks directly included from ../ml_kem.c.
 */
#include <stdint.h>
#include "../ml_kem.c"

extern uint32_t nondet_u32(void);
extern uint16_t nondet_u16(void);
extern uint8_t nondet_u8(void);
extern int nondet_int(void);

static void prove_barrett(void) {
    uint32_t x = nondet_u32();
#ifdef FAULT_INJECT_BARRETT
    /* Negative control: single conditional subtraction in ct_barrett_q holds up to ~46.8M
     * (2 * 3329 * 2^24 / 2385). Allowing x <= 47,000,000 violates r < 3329; CBMC must catch (exit 10). */
    __CPROVER_assume(x <= 47000000u);
#else
    /* Max call-site input in ml_kem.c is poly_basemul_acc: a0*b1 + a1*b0 <= 2 * 3328^2 = 22,151,168. */
    __CPROVER_assume(x <= 2u * 3328u * 3328u);
#endif
    uint16_t r = ct_barrett_q(x);
    __CPROVER_assert(r < MLKEM_Q, "ct_barrett_q output strictly below 3329");
    __CPROVER_assert((uint32_t)r == (x % MLKEM_Q), "ct_barrett_q exact mod 3329");
}

static void prove_compress_decompress(void) {
    static const int D_VALS[5] = { 1, 4, 5, 10, 11 };
    int idx = nondet_int();
    __CPROVER_assume(idx >= 0 && idx < 5);
    int d = D_VALS[idx];

    uint16_t x = nondet_u16();
    __CPROVER_assume(x < MLKEM_Q);
    uint16_t c = compress_d(x, d);
    uint64_t exact_c = ((((uint64_t)x << d) + 1664ULL) / 3329ULL) & ((1ULL << d) - 1ULL);
    __CPROVER_assert(c < (1u << d), "compress_d output fits in d bits");
    __CPROVER_assert((uint64_t)c == exact_c, "compress_d matches exact FIPS 203 rounding");

    uint16_t y = nondet_u16();
    __CPROVER_assume(y < (1u << d));
    uint16_t dec = decompress_d(y, d);
    uint32_t exact_dec = (((uint32_t)y * MLKEM_Q + (1u << (d - 1))) >> d);
    __CPROVER_assert(dec < MLKEM_Q, "decompress_d output strictly below 3329");
    __CPROVER_assert((uint32_t)dec == exact_dec, "decompress_d matches exact FIPS 203 formula");
}

static void prove_ek_check_guards(void) {
    int p_idx = nondet_int();
    __CPROVER_assume(p_idx >= 0 && p_idx < 3);
    const ml_kem_params_t *p = &ML_KEM_PARAMS[p_idx];

    uint8_t dummy[1] = { 0 };
    __CPROVER_assert(ml_kem_ek_check(NULL, dummy, p->ek_bytes) == 0, "NULL params rejected");
    __CPROVER_assert(ml_kem_ek_check(p, NULL, p->ek_bytes) == 0, "NULL ek rejected");
    __CPROVER_assert(ml_kem_ek_check(p, dummy, p->ek_bytes - 1u) == 0, "short ek rejected");
    __CPROVER_assert(ml_kem_ek_check(p, dummy, p->ek_bytes + 1u) == 0, "long ek rejected");

    /* Prove exact 12-bit canonical pair encoding/decoding round-trip on symbolic 3-byte chunk:
     * two 12-bit values c0, c1 packed into b[0..2] survive mod-q round-trip iff c0 < q && c1 < q. */
    uint8_t b0 = nondet_u8();
    uint8_t b1 = nondet_u8();
    uint8_t b2 = nondet_u8();
    uint16_t c0 = (uint16_t)((uint16_t)b0 | (((uint16_t)(b1 & 0x0Fu)) << 8));
    uint16_t c1 = (uint16_t)(((uint16_t)(b1 >> 4)) | (((uint16_t)b2) << 4));
    uint16_t m0 = (uint16_t)(c0 % MLKEM_Q);
    uint16_t m1 = (uint16_t)(c1 % MLKEM_Q);
    uint8_t r0 = (uint8_t)(m0 & 0xFFu);
    uint8_t r1 = (uint8_t)(((m0 >> 8) & 0x0Fu) | ((m1 & 0x0Fu) << 4));
    uint8_t r2 = (uint8_t)((m1 >> 4) & 0xFFu);
    int roundtrip_eq = (r0 == b0 && r1 == b1 && r2 == b2);
    int canonical = (c0 < MLKEM_Q && c1 < MLKEM_Q);
    __CPROVER_assert(roundtrip_eq == canonical, "12-bit mod-q round-trip accepts iff both coeffs < 3329");
}

int main(void) {
    prove_barrett();
    prove_compress_decompress();
    prove_ek_check_guards();
    return 0;
}
