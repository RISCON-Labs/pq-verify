/-
  formal/lean4/PqVerifyProofs.lean

  Machine-checked Lean 4 formal proofs for RISCON Labs pq-verify (FIPS 203 ML-KEM,
  FIPS 204 ML-DSA, and constant-time primitives in c11/hash.h).

  Every formula mirrors the exact integer constants and bit operations in:
    - c11/ml_kem.c: ct_barrett_q (multiplier 5039, shift 24), compress_d (multiplier 20642679, shift 36), decompress_d
    - c11/ml_dsa.c: mod_q, center_q, power2round (d=13), decompose (gamma2 in {95232, 261888}), use_hint
    - c11/hash.h:   ct_cmov byte kernel, ct_memeq zero-test mask

  Zero `sorry`, zero custom axioms, zero external SAT solver axioms (pure Lean 4 kernel).
  Verified with `lean formal/lean4/PqVerifyProofs.lean`.
-/

namespace PqVerify

/-! ## 1. FIPS 203 ML-KEM (q = 3329) Arithmetic Proofs -/

def MLKEM_Q : Nat := 3329

/-- Exact mirror of `ct_barrett_q` in `c11/ml_kem.c:25-32`. -/
def ctBarrettQ (x : Nat) : Nat :=
  let qEst := (x * 5039) / 16777216
  let r := x - qEst * MLKEM_Q
  if r >= MLKEM_Q then r - MLKEM_Q else r

/-- Exact proof over the full call-site domain `x <= 2 * 3328^2 = 22,151,168`. -/
theorem ctBarrettQ_exact (x : Nat) (hx : x ≤ 2 * 3328 * 3328) :
    ctBarrettQ x = x % MLKEM_Q ∧ ctBarrettQ x < MLKEM_Q := by
  simp only [ctBarrettQ, MLKEM_Q]
  by_cases h : x - x * 5039 / 16777216 * 3329 ≥ 3329
  · simp only [h, ↓reduceIte]; omega
  · simp only [h, ↓reduceIte]; omega

/-- Exact mirror of `compress_d` in `c11/ml_kem.c:132-136`. -/
def compressD (x d : Nat) : Nat :=
  (((x * (2 ^ d) + 1664) * 20642679) / (2 ^ 36)) % (2 ^ d)

/-- Exact FIPS 203 specification `round((2^d / q) * x) mod 2^d`. -/
def compressDSpec (x d : Nat) : Nat :=
  ((x * (2 ^ d) + 1664) / MLKEM_Q) % (2 ^ d)

/-- Exact mirror of `decompress_d` in `c11/ml_kem.c:138-140`. -/
def decompressD (y d : Nat) : Nat :=
  (y * MLKEM_Q + 2 ^ (d - 1)) / (2 ^ d)

/-- Modular distance on Z_q (shortest circular distance mod 3329). -/
def modDistQ (a b : Nat) : Nat :=
  let d1 := if a ≥ b then a - b else b - a
  let d2 := MLKEM_Q - d1
  if d1 ≤ d2 then d1 else d2

theorem modDistQ_le_iff (a b k : Nat) (ha : a < MLKEM_Q) (hb : b < MLKEM_Q) :
    modDistQ a b ≤ k ↔ (a + k ≥ b ∧ b + k ≥ a) ∨ (a + MLKEM_Q ≤ b + k) ∨ (b + MLKEM_Q ≤ a + k) := by
  simp only [modDistQ, MLKEM_Q] at *
  by_cases h1 : a ≥ b
  · simp only [h1, ↓reduceIte]
    by_cases h2 : a - b ≤ 3329 - (a - b)
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega
  · simp only [h1, ↓reduceIte]
    by_cases h2 : b - a ≤ 3329 - (b - a)
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega

/-- Key Barrett-division identity for `compress_d`: `3329 * 20642679 = 2^36 + 1655`,
    so `(num * 20642679) / 2^36 = num / 3329` for all `num <= 6,817,408` (covers all `x < 3329`, `d <= 11`). -/
theorem compressD_barrett_div_exact (num : Nat) (hnum : num ≤ 3328 * 2048 + 1664) :
    (num * 20642679) / (2 ^ 36) = num / 3329 := by
  have h1 : num / 3329 * (2 ^ 36) ≤ num * 20642679 := by omega
  have h2 : num * 20642679 < (num / 3329 + 1) * (2 ^ 36) := by omega
  omega

theorem compressD_exact (x d : Nat) (hx : x < MLKEM_Q) (hd : d ≤ 11) :
    compressD x d = compressDSpec x d ∧ compressD x d < 2 ^ d := by
  have hpow : 2 ^ d ≤ 2 ^ 11 := Nat.pow_le_pow_right (by omega) hd
  have hnum : x * (2 ^ d) + 1664 ≤ 3328 * 2048 + 1664 := by
    have : x * (2 ^ d) ≤ 3328 * 2048 := Nat.mul_le_mul (by unfold MLKEM_Q at hx; omega) hpow
    omega
  have hq := compressD_barrett_div_exact (x * (2 ^ d) + 1664) hnum
  have hpos : 0 < 2 ^ d := Nat.two_pow_pos d
  unfold compressD compressDSpec MLKEM_Q
  rw [hq]
  exact ⟨rfl, Nat.mod_lt _ hpos⟩

theorem compressD_exact_1 (x : Nat) (hx : x < MLKEM_Q) :
    compressD x 1 = compressDSpec x 1 ∧ compressD x 1 < 2 := compressD_exact x 1 hx (by omega)

theorem compressD_exact_4 (x : Nat) (hx : x < MLKEM_Q) :
    compressD x 4 = compressDSpec x 4 ∧ compressD x 4 < 16 := compressD_exact x 4 hx (by omega)

theorem compressD_exact_5 (x : Nat) (hx : x < MLKEM_Q) :
    compressD x 5 = compressDSpec x 5 ∧ compressD x 5 < 32 := compressD_exact x 5 hx (by omega)

theorem compressD_exact_10 (x : Nat) (hx : x < MLKEM_Q) :
    compressD x 10 = compressDSpec x 10 ∧ compressD x 10 < 1024 := compressD_exact x 10 hx (by omega)

theorem compressD_exact_11 (x : Nat) (hx : x < MLKEM_Q) :
    compressD x 11 = compressDSpec x 11 ∧ compressD x 11 < 2048 := compressD_exact x 11 hx (by omega)

theorem decompressD_lt_q_1 (y : Nat) (hy : y < 2) : decompressD y 1 < MLKEM_Q := by
  simp only [decompressD, MLKEM_Q] at *; omega

theorem decompressD_lt_q_4 (y : Nat) (hy : y < 16) : decompressD y 4 < MLKEM_Q := by
  simp only [decompressD, MLKEM_Q] at *; omega

theorem decompressD_lt_q_5 (y : Nat) (hy : y < 32) : decompressD y 5 < MLKEM_Q := by
  simp only [decompressD, MLKEM_Q] at *; omega

theorem decompressD_lt_q_10 (y : Nat) (hy : y < 1024) : decompressD y 10 < MLKEM_Q := by
  simp only [decompressD, MLKEM_Q] at *; omega

theorem decompressD_lt_q_11 (y : Nat) (hy : y < 2048) : decompressD y 11 < MLKEM_Q := by
  simp only [decompressD, MLKEM_Q] at *; omega

/-- FIPS 203 compression round-trip error bounds: `|Decompress_d(Compress_d(x)) - x|_q <= ceil(q / 2^(d+1))`. -/
theorem roundtrip_bound_1 (x : Nat) (hx : x < MLKEM_Q) :
    modDistQ (decompressD (compressD x 1) 1) x ≤ 833 := by
  have hc := compressD_exact_1 x hx
  have hdec := decompressD_lt_q_1 (compressD x 1) hc.2
  rw [modDistQ_le_iff _ _ _ hdec hx, hc.1]
  simp only [decompressD, compressDSpec, MLKEM_Q] at *
  by_cases hw : (x * 2 ^ 1 + 1664) / 3329 < 2 ^ 1
  · rw [Nat.mod_eq_of_lt hw]; left; omega
  · have hq : (x * 2 ^ 1 + 1664) / 3329 = 2 ^ 1 := by omega
    rw [hq]; right; left; omega

theorem roundtrip_bound_4 (x : Nat) (hx : x < MLKEM_Q) :
    modDistQ (decompressD (compressD x 4) 4) x ≤ 104 := by
  have hc := compressD_exact_4 x hx
  have hdec := decompressD_lt_q_4 (compressD x 4) hc.2
  rw [modDistQ_le_iff _ _ _ hdec hx, hc.1]
  simp only [decompressD, compressDSpec, MLKEM_Q] at *
  by_cases hw : (x * 2 ^ 4 + 1664) / 3329 < 2 ^ 4
  · rw [Nat.mod_eq_of_lt hw]; left; omega
  · have hq : (x * 2 ^ 4 + 1664) / 3329 = 2 ^ 4 := by omega
    rw [hq]; right; left; omega

theorem roundtrip_bound_5 (x : Nat) (hx : x < MLKEM_Q) :
    modDistQ (decompressD (compressD x 5) 5) x ≤ 52 := by
  have hc := compressD_exact_5 x hx
  have hdec := decompressD_lt_q_5 (compressD x 5) hc.2
  rw [modDistQ_le_iff _ _ _ hdec hx, hc.1]
  simp only [decompressD, compressDSpec, MLKEM_Q] at *
  by_cases hw : (x * 2 ^ 5 + 1664) / 3329 < 2 ^ 5
  · rw [Nat.mod_eq_of_lt hw]; left; omega
  · have hq : (x * 2 ^ 5 + 1664) / 3329 = 2 ^ 5 := by omega
    rw [hq]; right; left; omega

theorem roundtrip_bound_10 (x : Nat) (hx : x < MLKEM_Q) :
    modDistQ (decompressD (compressD x 10) 10) x ≤ 2 := by
  have hc := compressD_exact_10 x hx
  have hdec := decompressD_lt_q_10 (compressD x 10) hc.2
  rw [modDistQ_le_iff _ _ _ hdec hx, hc.1]
  simp only [decompressD, compressDSpec, MLKEM_Q] at *
  by_cases hw : (x * 2 ^ 10 + 1664) / 3329 < 2 ^ 10
  · rw [Nat.mod_eq_of_lt hw]; left; omega
  · have hq : (x * 2 ^ 10 + 1664) / 3329 = 2 ^ 10 := by omega
    rw [hq]; right; left; omega

theorem roundtrip_bound_11 (x : Nat) (hx : x < MLKEM_Q) :
    modDistQ (decompressD (compressD x 11) 11) x ≤ 1 := by
  have hc := compressD_exact_11 x hx
  have hdec := decompressD_lt_q_11 (compressD x 11) hc.2
  rw [modDistQ_le_iff _ _ _ hdec hx, hc.1]
  simp only [decompressD, compressDSpec, MLKEM_Q] at *
  by_cases hw : (x * 2 ^ 11 + 1664) / 3329 < 2 ^ 11
  · rw [Nat.mod_eq_of_lt hw]; left; omega
  · have hq : (x * 2 ^ 11 + 1664) / 3329 = 2 ^ 11 := by omega
    rw [hq]; right; left; omega


/-! ## 2. FIPS 204 ML-DSA (q = 8380417) Arithmetic Proofs -/

def MLDSA_Q : Int := 8380417
def MLDSA_TWO_D : Int := 8192      -- 2^13
def MLDSA_HALF_TWO_D : Int := 4096 -- 2^12

/-- Exact mirror of `mod_q` in `c11/ml_dsa.c:29-33` using Euclidean remainder `Int.emod`. -/
def dsaModQ (x : Int) : Int := x % MLDSA_Q

/-- Exact mirror of `center_q` in `c11/ml_dsa.c:35-39`. -/
def dsaCenterQ (x : Int) : Int :=
  let r := dsaModQ x
  if r > (MLDSA_Q - 1) / 2 then r - MLDSA_Q else r

theorem dsaCenterQ_spec (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    -(MLDSA_Q - 1) / 2 ≤ dsaCenterQ r ∧
    dsaCenterQ r ≤ (MLDSA_Q - 1) / 2 ∧
    dsaModQ (dsaCenterQ r) = r := by
  simp only [dsaCenterQ, dsaModQ, MLDSA_Q] at *
  by_cases h : r % 8380417 > (8380417 - 1) / 2
  · simp only [h, ↓reduceIte]; omega
  · simp only [h, ↓reduceIte]; omega

/-- Exact mirror of `power2round` in `c11/ml_dsa.c:139-144` (FIPS 204 Algorithm 35). -/
def power2Round (r : Int) : Int × Int :=
  let rp := dsaModQ r
  let rem0 := rp % MLDSA_TWO_D
  let r0 := if rem0 > MLDSA_HALF_TWO_D then rem0 - MLDSA_TWO_D else rem0
  let r1 := (rp - r0) / MLDSA_TWO_D
  (r1, r0)

theorem power2Round_exact (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    (power2Round r).1 * MLDSA_TWO_D + (power2Round r).2 = r ∧
    -MLDSA_HALF_TWO_D < (power2Round r).2 ∧ (power2Round r).2 ≤ MLDSA_HALF_TWO_D ∧
    0 ≤ (power2Round r).1 ∧ (power2Round r).1 ≤ 1023 := by
  simp only [power2Round, dsaModQ, MLDSA_Q, MLDSA_TWO_D, MLDSA_HALF_TWO_D] at *
  by_cases h : r % 8380417 % 8192 > 4096
  · simp only [h, ↓reduceIte]; omega
  · simp only [h, ↓reduceIte]; omega

/-- Exact mirror of `decompose` in `c11/ml_dsa.c:146-158` (FIPS 204 Algorithm 36). -/
def dsaDecompose (r gamma2 : Int) : Int × Int :=
  let rp := dsaModQ r
  let twoG2 := 2 * gamma2
  let rem0 := rp % twoG2
  let rem := if rem0 > gamma2 then rem0 - twoG2 else rem0
  if rp - rem = MLDSA_Q - 1 then
    (0, rem - 1)
  else
    ((rp - rem) / twoG2, rem)

/-- Exact mirror of `use_hint` in `c11/ml_dsa.c:178-187` (FIPS 204 Algorithm 40). -/
def dsaUseHint (h : Nat) (r gamma2 : Int) : Int :=
  let m := (MLDSA_Q - 1) / (2 * gamma2)
  let pair := dsaDecompose r gamma2
  let r1 := pair.1
  let r0 := pair.2
  if h = 1 then
    if r0 > 0 then (r1 + 1) % m else (r1 + m - 1) % m
  else
    r1

theorem dsaDecompose_exact_95232 (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    dsaModQ ((dsaDecompose r 95232).1 * (2 * 95232) + (dsaDecompose r 95232).2) = r ∧
    -95232 ≤ (dsaDecompose r 95232).2 ∧ (dsaDecompose r 95232).2 ≤ 95232 ∧
    0 ≤ (dsaDecompose r 95232).1 ∧ (dsaDecompose r 95232).1 < 44 := by
  simp only [dsaDecompose, dsaModQ, MLDSA_Q] at *
  by_cases h1 : r % 8380417 % (2 * 95232) > 95232
  · simp only [h1, ↓reduceIte]
    by_cases h2 : r % 8380417 - (r % 8380417 % (2 * 95232) - 2 * 95232) = 8380417 - 1
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega
  · simp only [h1, ↓reduceIte]
    by_cases h2 : r % 8380417 - r % 8380417 % (2 * 95232) = 8380417 - 1
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega

theorem dsaDecompose_exact_261888 (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    dsaModQ ((dsaDecompose r 261888).1 * (2 * 261888) + (dsaDecompose r 261888).2) = r ∧
    -261888 ≤ (dsaDecompose r 261888).2 ∧ (dsaDecompose r 261888).2 ≤ 261888 ∧
    0 ≤ (dsaDecompose r 261888).1 ∧ (dsaDecompose r 261888).1 < 16 := by
  simp only [dsaDecompose, dsaModQ, MLDSA_Q] at *
  by_cases h1 : r % 8380417 % (2 * 261888) > 261888
  · simp only [h1, ↓reduceIte]
    by_cases h2 : r % 8380417 - (r % 8380417 % (2 * 261888) - 2 * 261888) = 8380417 - 1
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega
  · simp only [h1, ↓reduceIte]
    by_cases h2 : r % 8380417 - r % 8380417 % (2 * 261888) = 8380417 - 1
    · simp only [h2, ↓reduceIte]; omega
    · simp only [h2, ↓reduceIte]; omega

theorem dsaUseHint_bounds_95232 (h : Nat) (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    0 ≤ dsaUseHint h r 95232 ∧ dsaUseHint h r 95232 < 44 ∧
    dsaUseHint 0 r 95232 = (dsaDecompose r 95232).1 := by
  have hd := dsaDecompose_exact_95232 r hr0 hr1
  simp only [dsaUseHint, MLDSA_Q]
  split
  · split <;> omega
  · omega

theorem dsaUseHint_bounds_261888 (h : Nat) (r : Int) (hr0 : 0 ≤ r) (hr1 : r < MLDSA_Q) :
    0 ≤ dsaUseHint h r 261888 ∧ dsaUseHint h r 261888 < 16 ∧
    dsaUseHint 0 r 261888 = (dsaDecompose r 261888).1 := by
  have hd := dsaDecompose_exact_261888 r hr0 hr1
  simp only [dsaUseHint, MLDSA_Q]
  split
  · split <;> omega
  · omega


/-! ## 3. Constant-Time Primitive Proofs (`c11/hash.h:83-98`, pure Lean 4 kernel) -/

/-- Byte-level kernel of `ct_cmov` (`dst[i] ^= mask & (dst[i] ^ src[i])`). -/
def ctCmovByte (dst src : UInt8) (cond : UInt32) : UInt8 :=
  let mask : UInt8 := ((0 : UInt32) - (cond &&& (1 : UInt32))).toUInt8
  dst ^^^ (mask &&& (dst ^^^ src))

theorem ctCmovByte_select_one (dst src : UInt8) (cond : UInt32) (hc : (cond &&& (1 : UInt32)) = 1) :
    ctCmovByte dst src cond = src := by
  unfold ctCmovByte
  rw [hc]
  have hmask : ((0 : UInt32) - (1 : UInt32)).toUInt8 = (255 : UInt8) := by decide
  rw [hmask]
  apply UInt8.eq_of_toBitVec_eq
  change dst.toBitVec ^^^ (BitVec.allOnes 8 &&& (dst.toBitVec ^^^ src.toBitVec)) = src.toBitVec
  rw [BitVec.allOnes_and, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem ctCmovByte_select_zero (dst src : UInt8) (cond : UInt32) (hc : (cond &&& (1 : UInt32)) = 0) :
    ctCmovByte dst src cond = dst := by
  unfold ctCmovByte
  rw [hc]
  have hmask : ((0 : UInt32) - (0 : UInt32)).toUInt8 = (0 : UInt8) := by decide
  rw [hmask]
  apply UInt8.eq_of_toBitVec_eq
  simp

/-- Bit-level zero-test kernel of `ct_memeq` (`1u & ((diff - 1u) >> 31)`). -/
def ctMemeqMask (diff : UInt32) : UInt32 :=
  (1 : UInt32) &&& ((diff - (1 : UInt32)) >>> (31 : UInt32))

/-- For any accumulated OR-of-XOR byte difference (`diff < 256`), `ctMemeqMask diff = 1` iff `diff = 0`. -/
theorem ctMemeqMask_spec (diff : UInt32) (hbound : diff < (256 : UInt32)) :
    ctMemeqMask diff = if diff = 0 then 1 else 0 := by
  by_cases h0 : diff = 0
  · subst h0; decide
  · simp only [h0, ↓reduceIte]
    have hpos : 0 < diff.toNat := by
      cases Nat.eq_zero_or_pos diff.toNat with
      | inl hz =>
        exfalso
        apply h0
        exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hz)
      | inr hp => exact hp
    have hlt : diff.toNat < 256 := hbound
    apply UInt32.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    unfold ctMemeqMask
    have hsub : (diff - (1 : UInt32)).toNat = diff.toNat - 1 := by
      rw [UInt32.toNat_sub_of_le]
      · simp
      · exact hpos
    have hshr : ((diff - (1 : UInt32)) >>> (31 : UInt32)).toNat = 0 := by
      rw [UInt32.toNat_shiftRight]
      simp [hsub]
      omega
    have hand : ((1 : UInt32) &&& ((diff - (1 : UInt32)) >>> (31 : UInt32))).toNat = 0 := by
      rw [UInt32.toNat_and, hshr]
      simp
    exact hand

/-- List-level functional model of `ct_memeq` over equal-length byte buffers. -/
def ctDiffAcc : List UInt8 → List UInt8 → UInt32
  | [], [] => 0
  | x :: xs, y :: ys => (x ^^^ y).toUInt32 ||| ctDiffAcc xs ys
  | _, _ => 1

theorem uint8_toUInt32_lt_256 (b : UInt8) : b.toUInt32 < (256 : UInt32) := by
  exact b.toBitVec.isLt

theorem uint32_or_lt_256 (u v : UInt32) (hu : u < (256 : UInt32)) (hv : v < (256 : UInt32)) :
    (u ||| v) < (256 : UInt32) := by
  rw [UInt32.lt_iff_toNat_lt, UInt32.toNat_or]
  have h1 : u.toNat < 2 ^ 8 := hu
  have h2 : v.toNat < 2 ^ 8 := hv
  have h3 : u.toNat ||| v.toNat < 2 ^ 8 := Nat.or_lt_two_pow h1 h2
  exact h3

theorem ctDiffAcc_lt_256 : ∀ (a b : List UInt8), a.length = b.length → ctDiffAcc a b < (256 : UInt32) := by
  intro a b hlen
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => decide
    | cons _ _ => cases hlen
  | cons x xs ih =>
    cases b with
    | nil => cases hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      exact uint32_or_lt_256 _ _ (uint8_toUInt32_lt_256 (x ^^^ y)) (ih ys hlen)

theorem uint32_or_eq_zero_iff (u v : UInt32) : (u ||| v) = 0 ↔ u = 0 ∧ v = 0 := by
  constructor
  · intro h
    have hb : u.toBitVec ||| v.toBitVec = 0#32 := congrArg UInt32.toBitVec h
    constructor
    · apply UInt32.eq_of_toBitVec_eq
      ext i hi
      have hi' := congrArg (fun bv : BitVec 32 => bv[i]) hb
      simp at hi'
      simpa using hi'.1
    · apply UInt32.eq_of_toBitVec_eq
      ext i hi
      have hi' := congrArg (fun bv : BitVec 32 => bv[i]) hb
      simp at hi'
      simpa using hi'.2
  · rintro ⟨rfl, rfl⟩
    decide

theorem uint8_xor_toUInt32_eq_zero_iff (p q : UInt8) : (p ^^^ q).toUInt32 = 0 ↔ p = q := by
  constructor
  · intro h
    have hnat : (p ^^^ q).toNat = 0 := by
      have := congrArg UInt32.toNat h
      simpa using this
    have hbv : p.toBitVec ^^^ q.toBitVec = 0#8 := by
      apply BitVec.eq_of_toNat_eq
      simpa using hnat
    apply UInt8.eq_of_toBitVec_eq
    have : (p.toBitVec ^^^ q.toBitVec) ^^^ q.toBitVec = 0#8 ^^^ q.toBitVec := congrArg (· ^^^ q.toBitVec) hbv
    simpa [BitVec.xor_assoc, BitVec.xor_self] using this
  · rintro rfl
    apply UInt32.eq_of_toBitVec_eq
    simp

theorem ctDiffAcc_eq_zero_iff : ∀ (a b : List UInt8), a.length = b.length → (ctDiffAcc a b = 0 ↔ a = b) := by
  intro a b hlen
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => simp [ctDiffAcc]
    | cons _ _ => cases hlen
  | cons x xs ih =>
    cases b with
    | nil => cases hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      unfold ctDiffAcc
      rw [uint32_or_eq_zero_iff, uint8_xor_toUInt32_eq_zero_iff, ih ys hlen]
      simp

def ctMemeqList (a b : List UInt8) : UInt32 :=
  ctMemeqMask (ctDiffAcc a b)

theorem ctMemeqList_spec (a b : List UInt8) (hlen : a.length = b.length) :
    ctMemeqList a b = 1 ↔ a = b := by
  unfold ctMemeqList
  rw [ctMemeqMask_spec _ (ctDiffAcc_lt_256 a b hlen)]
  by_cases h : ctDiffAcc a b = 0
  · simp only [h, ↓reduceIte]
    exact ⟨fun _ => (ctDiffAcc_eq_zero_iff a b hlen).mp h, fun _ => trivial⟩
  · simp only [h, ↓reduceIte]
    have hne : a ≠ b := fun heq => h ((ctDiffAcc_eq_zero_iff a b hlen).mpr heq)
    exact ⟨fun h01 => absurd h01 (by decide), fun heq => absurd heq hne⟩

/-! ## 4. Axiom Audit (must show zero `sorryAx`, zero custom axioms, zero external solver axioms) -/
#print axioms ctBarrettQ_exact
#print axioms compressD_exact
#print axioms roundtrip_bound_1
#print axioms roundtrip_bound_4
#print axioms roundtrip_bound_5
#print axioms roundtrip_bound_10
#print axioms roundtrip_bound_11
#print axioms dsaCenterQ_spec
#print axioms power2Round_exact
#print axioms dsaDecompose_exact_95232
#print axioms dsaDecompose_exact_261888
#print axioms dsaUseHint_bounds_95232
#print axioms dsaUseHint_bounds_261888
#print axioms ctCmovByte_select_one
#print axioms ctCmovByte_select_zero
#print axioms ctMemeqMask_spec
#print axioms ctMemeqList_spec

end PqVerify
