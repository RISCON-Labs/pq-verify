# Lean 4 Machine-Checked Proofs (`PqVerifyProofs.lean`)

Machine-checked proofs verified with **Lean 4.36.0** using pure kernel axioms only (`[propext, Classical.choice, Quot.sound]` or `[propext, Quot.sound]`), with **zero `sorryAx`, zero custom axioms, and zero external SAT solver axioms**.

## Proved Theorems (17 audited theorems)
1. **FIPS 203 ML-KEM (`c11/ml_kem.c`)**:
   - `ctBarrettQ_exact`: exactness of `(x * 5039) >> 24` conditional subtraction over full call-site domain `x ≤ 2 * 3328^2 = 22,151,168`.
   - `compressD_exact` (and `d ∈ {1, 4, 5, 10, 11}` specializations): exactness of `((x << d) + 1664) * 20642679 >> 36` against FIPS 203 exact rounding for all `x < 3329`, `d ≤ 11`.
   - `decompressD_lt_q_{1,4,5,10,11}` and `roundtrip_bound_{1,4,5,10,11}`: exact circular `Z_q` compression round-trip error bounds (`≤ 833, 104, 52, 2, 1`).
2. **FIPS 204 ML-DSA (`c11/ml_dsa.c`)**:
   - `dsaCenterQ_spec`, `power2Round_exact` (FIPS 204 Algorithm 35), `dsaDecompose_exact_95232`, `dsaDecompose_exact_261888` (Algorithm 36), `dsaUseHint_bounds_95232`, `dsaUseHint_bounds_261888` (Algorithm 40).
3. **Constant-Time Primitives (`c11/hash.h`)**:
   - `ctCmovByte_select_one`, `ctCmovByte_select_zero`, `ctMemeqMask_spec`, `ctMemeqList_spec`.

## Honest Scope Boundary: NIST HQC-256
NIST selected HQC on `2025-03-11` (NIST IR 8545) as a backup code-based KEM, with the final FIPS draft and official ACVP test vectors targeted for ~2027. `pq-verify` intentionally does **not** ship unverified or stub HQC code ahead of finalized NIST FIPS/ACVP vectors.
