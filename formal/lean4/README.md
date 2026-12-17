# Lean 4 Machine-Checked Proofs (`PqVerifyProofs.lean`)

Machine-checked proofs verified with **Lean 4.36.0** using pure kernel axioms only (`[propext, Classical.choice, Quot.sound]` or `[propext, Quot.sound]`), with **zero `sorryAx`, zero custom axioms, and zero external SAT solver axioms**.

## Proved Theorems (35 total: 17 `#print axioms`-audited top-level theorems + 18 supporting theorems)

All 35 `theorem` declarations in `PqVerifyProofs.lean` are typechecked by Lean 4.36.0. CI verifies `#print axioms` on the 17 top-level target theorems listed below; the remaining 18 supporting helper and specialization theorems are proved in the same file and used directly by those proofs.

### 17 Axiom-Audited Top-Level Theorems
1. **FIPS 203 ML-KEM (`c11/ml_kem.c`, 7 audited):**
   - `ctBarrettQ_exact`: exactness of `(x * 5039) >> 24` conditional subtraction over full call-site domain `x ≤ 2 * 3328^2 = 22,151,168`.
   - `compressD_exact`: exactness of `((x << d) + 1664) * 20642679 >> 36` against FIPS 203 exact rounding for all `x < 3329`, `d ≤ 11`.
   - `roundtrip_bound_1`, `roundtrip_bound_4`, `roundtrip_bound_5`, `roundtrip_bound_10`, `roundtrip_bound_11`: exact circular `Z_q` compression round-trip error bounds (`≤ 833, 104, 52, 2, 1`).
2. **FIPS 204 ML-DSA (`c11/ml_dsa.c`, 6 audited):**
   - `dsaCenterQ_spec`, `power2Round_exact` (FIPS 204 Algorithm 35), `dsaDecompose_exact_95232`, `dsaDecompose_exact_261888` (Algorithm 36), `dsaUseHint_bounds_95232`, `dsaUseHint_bounds_261888` (Algorithm 40).
3. **Constant-Time Primitives (`c11/hash.h`, 4 audited):**
   - `ctCmovByte_select_one`, `ctCmovByte_select_zero`, `ctMemeqMask_spec`, `ctMemeqList_spec`.

### 18 Supporting Helper and Specialization Theorems
- **ML-KEM (12):** `modDistQ_le_iff`, `compressD_barrett_div_exact`, `compressD_exact_{1,4,5,10,11}`, `decompressD_lt_q_{1,4,5,10,11}`.
- **Constant-time byte/list helpers (6):** `uint8_toUInt32_lt_256`, `uint32_or_lt_256`, `ctDiffAcc_lt_256`, `uint32_or_eq_zero_iff`, `uint8_xor_toUInt32_eq_zero_iff`, `ctDiffAcc_eq_zero_iff`.

## Scope Boundary: NIST HQC
NIST selected HQC on `2025-03-11` (NIST IR 8545) as a backup code-based KEM, with the final FIPS standard and official ACVP test vectors still pending (targeted ~2027). `pq-verify` intentionally omits HQC until official FIPS/ACVP vectors freeze.
