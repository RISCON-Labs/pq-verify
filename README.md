# pq-verify

Two independently written verifiers for the NIST post-quantum standards. Each one is checked against NIST's published test vectors, against the other, and against liboqs and OpenSSL.

| Standard | Algorithms | Interfaces |
|---|---|---|
| ML-KEM, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | key generation, key checks, encapsulation, decapsulation |
| ML-DSA, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-44, ML-DSA-65, ML-DSA-87 | internal, external mu, pure, HashML-DSA pre-hash |
| SLH-DSA, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | all 12 parameter sets | internal, pure, HashSLH-DSA pre-hash |

## Why two engines

Two implementations that share no code are unlikely to make the same mistake, so a disagreement between them points to a bug in one of them.

- `c11/` is ISO C11 and uses only the C standard library. It was written by Gemini 4 Carbon.
- `go/` is Go and uses only the standard library, and none of its crypto packages. It was written by Claude Sonnet 5.5 under an instruction not to read the C11 source.

Both implement SHA-2, SHA-3/SHAKE, ML-KEM, ML-DSA and SLH-DSA from the standards. Both speak the same line protocol ([CLI_PROTOCOL.md](CLI_PROTOCOL.md)), so any input can be given to both and the answers compared.

## What is checked

CI runs four parallel jobs on every push, on Ubuntu 24.04:

1. The C11 engine builds with GCC and with Clang under `-std=c11 -O3 -Wall -Wextra -Werror`, plus an ASan+UBSan binary (`make -C c11 asan`).
2. Four CBMC formal proofs verify constant-time helpers (`ct_memeq`, `ct_cmov`), FIPS 203 ML-KEM arithmetic (`ct_barrett_q`, `compress_d`, `decompress_d`, 12-bit canonicality), FIPS 204 ML-DSA modular rounding (`power2round`, `decompose`, `use_hint`, `center_q`), and ML-DSA hint unpacking (`decode_hints` memory safety and structural invariants), paired with four fault-injection negative controls that must fail with CBMC exit code `10`.
3. A Lean 4.36.0 job typechecks `formal/lean4/PqVerifyProofs.lean` (17 audited theorems covering exact ML-KEM Barrett/compression constants and round-trip error bounds, ML-DSA `power2round`/`decompose`/`use_hint`, and `ct_cmov`/`ct_memeq`) with zero `sorryAx`, zero custom axioms, and zero external SAT solver axioms.
4. All 2,103 NIST ACVP test cases pass on the C11 engine and all 2,103 pass on the Go engine (built and unit-tested in parallel).
5. The tool tests, adversarial boundary parity suite, and 124-case systematic fault-injection suite (`tests/test_fault_injection_100.py`, 372 binary fault evaluations) pass against C11 release, C11 ASan+UBSan, and Go with zero mismatches and zero sanitizer errors. There is no stand-in verifier in the tests.

These are run by hand, because they are slow or need an external library. The table gives the last recorded results.

| Check | How | Result |
|---|---|---|
| 1,000,000 random inputs, valid and malformed, given to both engines | `harness/million_cross_verify.py` | 0 differences, in two runs with different seeds (2026-11-30 and 2026-12-01, macOS arm64) |
| liboqs 0.16.0 | `harness/run_sota_comparison.py` | Same shared secret for all 3 ML-KEM parameter sets. For 9 signature algorithms (ML-DSA-44/65/87 and the six SLH-DSA `f` sets), liboqs and both engines accept the valid signature and reject a changed one |
| OpenSSL 4.1.0 | `harness/run_sota_comparison.py` | Signatures made by OpenSSL for ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f verify in both engines. A one-bit change is rejected by both |
| Timing of ML-KEM-512/768/1024 decapsulation, valid against tampered ciphertexts | `<engine> timing-audit all` | Cropped Welch `\|t\|` stayed below 1.3 across all three ML-KEM parameter sets on both engines (25,000 pairs for C11, 20,000 samples for Go), against a threshold of 4.5 (2026-12-01, macOS arm64). The value changes from run to run |

### Test vectors

The eight files in `vectors/` are unmodified copies of `gen-val/json-files/<name>/internalProjection.json` from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit `975de31eb83d87039ec88934fdc47d8c312b892d`. Their Git blob hashes equal the upstream ones at that commit. `vectors/MANIFEST.json` lists the SHA-256, size and test count of each file.

## Limits

- Nobody outside the project has audited this code.
- CBMC and Lean 4 proofs cover arithmetic kernels, constant-time helpers, and bounded hint unpacking (`k <= 4, omega <= 4` symbolic plus full `ML_DSA_PARAMS` layout checks); full end-to-end Keccak/NTT equivalence is checked by NIST ACVP vectors and differential fuzzing, not CBMC or Lean 4.
- NIST selected HQC on 2025-03-11 (NIST IR 8545) as a backup code-based KEM, with the final FIPS standard and official ACVP test vectors still pending (targeted ~2027). `pq-verify` intentionally omits HQC until official FIPS/ACVP vectors freeze.
- The timing check covers ML-KEM decapsulation only and is a statistical smoke test. It does not prove constant-time execution across compilers or CPUs. Key generation and signing have not been examined for side channels.
- The engines take keys as hexadecimal text on standard input. That suits verification and testing. It is not a way to hold long-term private keys; use a maintained library for that.
- CI covers Linux on x86-64. macOS on arm64 has been run by hand.

## Build and run

```sh
make -C c11                                   # builds c11/build/pq_verify_c11
make -C c11 asan                              # builds c11/build/pq_verify_c11_asan (ASan+UBSan)
make -C c11 cbmc && make -C c11 cbmc-negative # runs CBMC formal proofs + fault-injection negative controls
(cd go && go build -o pq_verify_go .)         # builds go/pq_verify_go

python3 harness/acvp_runner.py c11/build/pq_verify_c11 vectors
python3 harness/acvp_runner.py go/pq_verify_go vectors
PQ_VERIFY_REQUIRE_ASAN=1 python3 -m unittest discover -s tests -v

# one command per line on standard input, one answer per line on standard output
echo "KEM_EK_CHECK ML-KEM-768 <encapsulation key in hex>" | c11/build/pq_verify_c11 batch

# ML-KEM decapsulation timing smoke test (single parameter set or all three)
c11/build/pq_verify_c11 timing-audit all
go/pq_verify_go timing-audit all

# compare both engines on random inputs (count and seed are optional)
python3 harness/million_cross_verify.py c11/build/pq_verify_c11 go/pq_verify_go 1000000 20261201
```

`harness/run_sota_comparison.py` needs `harness/sota_compare.c` built against liboqs, and an `openssl` that implements ML-DSA and SLH-DSA (3.5 or later). Without such an `openssl` the OpenSSL part is skipped and reported as skipped.

## Tools

The tools find the engines in this repository by default. `PQ_VERIFY_C11_BIN`, `PQ_VERIFY_GO_BIN`, `--c11-bin` and `--go-bin` point them elsewhere. Their key-generation commands make throwaway test keys; handling of real signing keys is outside this repository.

**`tools/release_sign_pq.py`** adds a post-quantum signature to a release that already has an Ed25519 signature. It changes neither the artifact nor the existing signature. It writes a sidecar file, `.pqsig.json`, holding an ML-DSA or SLH-DSA signature over the artifact hashes (SHA-256 and SHA3-256), the hashes of the Ed25519 signature, the fingerprints of both public keys and a context string. `verify` passes only when the Ed25519 signature verifies under strict RFC 8032 checks, the post-quantum signature verifies in both engines, and both keys are the ones the caller pinned. A missing engine is a rejection.

**`tools/archive_reseal.py`** wraps an existing file, and optionally its old signature, in an envelope without modifying either. The envelope holds the SHA-256 and SHA3-256 of the original, the time of wrapping as declared by the signer, the hash of the previous envelope, and one signature per configured algorithm (by default SLH-DSA-SHAKE-128f and ML-DSA-65). `verify` recomputes the hashes, checks the link to the previous envelope, checks every signature against pinned keys in both engines, and prints the original hash and the declared time. The declared time is not proof of when the wrapping happened.

**`tools/stateful_sig_auditor.py`** reads signing logs of the stateful hash-based schemes in [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) (LMS, HSS, XMSS, XMSS^MT) in JSONL, JSON or CSV. It reports a one-time key index used twice, a state that moved backwards, two signers advancing from the same state, and an index outside the tree. It audits logs only and does not verify signatures.

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) at your option (`Copyright (c) 2026 RISCON Co., Ltd. and pq-verify Contributors`). See [NOTICE](NOTICE) for the origin of the NIST test vectors.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
