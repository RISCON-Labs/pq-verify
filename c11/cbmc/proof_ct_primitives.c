/*
 * proof_ct_primitives.c — CBMC formal verification harness for constant-time helpers in hash.h.
 * Proves exact functional equivalence and memory safety of ct_memeq and ct_cmov.
 */
#include <stddef.h>
#include <stdint.h>
#include "../hash.h"

extern size_t nondet_size(void);
extern uint32_t nondet_u32(void);
extern uint8_t nondet_u8(void);

int main(void) {
    size_t len = nondet_size();
    __CPROVER_assume(len <= 32u);

    uint8_t a[32];
    uint8_t b[32];
    uint8_t dst[32];
    uint8_t orig[32];

    for (size_t i = 0; i < 32u; i++) {
        a[i] = nondet_u8();
        b[i] = nondet_u8();
        dst[i] = a[i];
        orig[i] = a[i];
    }

    int expected_eq = 1;
    for (size_t i = 0; i < len; i++) {
        if (a[i] != b[i]) {
            expected_eq = 0;
        }
    }

#ifdef FAULT_INJECT_CT_MEMEQ
    /* Negative control: drop the last byte when len > 0; CBMC must catch this (exit 10). */
    size_t check_len = (len > 0u) ? (len - 1u) : 0u;
    int got_eq = ct_memeq(a, b, check_len);
#else
    int got_eq = ct_memeq(a, b, len);
#endif
    __CPROVER_assert(got_eq == 0 || got_eq == 1, "ct_memeq returns boolean 0 or 1");
    __CPROVER_assert(got_eq == expected_eq, "ct_memeq matches byte-wise equality");

    uint32_t cond = nondet_u32();
    ct_cmov(dst, b, len, cond);

    for (size_t i = 0; i < 32u; i++) {
        if (i < len && (cond & 1u) == 1u) {
            __CPROVER_assert(dst[i] == b[i], "ct_cmov copies src when cond lsb is 1");
        } else {
            __CPROVER_assert(dst[i] == orig[i], "ct_cmov preserves dst when cond lsb is 0 or i >= len");
        }
    }
    return 0;
}
