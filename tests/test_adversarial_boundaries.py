#!/usr/bin/env python3
"""Adversarial boundary, negative-control, and C11/ASan/Go parity test suite.

Exercises FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), batch-protocol
malformed inputs, and DER SPKI parser bounds against the real engines built from
this repository. Every batch command must yield identical verdicts across C11,
C11 ASan+UBSan (when built), and Go, with zero crashes or sanitizer errors.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C11_BIN = Path(os.environ.get("PQ_VERIFY_C11_BIN") or ROOT / "c11" / "build" / "pq_verify_c11")
C11_ASAN_BIN = Path(os.environ.get("PQ_VERIFY_C11_ASAN_BIN") or ROOT / "c11" / "build" / "pq_verify_c11_asan")
GO_BIN = Path(os.environ.get("PQ_VERIFY_GO_BIN") or ROOT / "go" / "pq_verify_go")

ML_KEM_SPECS = (
    ("ML-KEM-512", 2, 800, 1632, 768),
    ("ML-KEM-768", 3, 1184, 2400, 1088),
    ("ML-KEM-1024", 4, 1568, 3168, 1568),
)

ML_DSA_SPECS = (
    # name, k, l, omega, c_tilde_bytes, gamma1_bits, pk_bytes, sk_bytes, sig_bytes
    ("ML-DSA-44", 4, 4, 80, 32, 18, 1312, 2560, 2420),
    ("ML-DSA-65", 6, 5, 55, 48, 20, 1952, 4032, 3309),
    ("ML-DSA-87", 8, 7, 75, 64, 20, 2592, 4896, 4627),
)

SLH_DSA_SAMPLE = (
    ("SLH-DSA-SHA2-128f", 16),
    ("SLH-DSA-SHAKE-128f", 16),
    ("SLH-DSA-SHAKE-192s", 24),
    ("SLH-DSA-SHA2-256f", 32),
)


def _load_sota_module():
    spec = importlib.util.spec_from_file_location("run_sota_comparison", ROOT / "harness" / "run_sota_comparison.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _flip_byte(hex_str: str, byte_index: int, mask: int = 0x01) -> str:
    raw = bytearray.fromhex(hex_str)
    raw[byte_index] ^= mask
    return raw.hex()


def _set_12bit_coeff(ek_hex: str, coeff_index: int, val: int) -> str:
    raw = bytearray.fromhex(ek_hex)
    pair = coeff_index // 2
    base = pair * 3
    if coeff_index % 2 == 0:
        raw[base] = val & 0xFF
        raw[base + 1] = (raw[base + 1] & 0xF0) | ((val >> 8) & 0x0F)
    else:
        raw[base + 1] = (raw[base + 1] & 0x0F) | ((val & 0x0F) << 4)
        raw[base + 2] = (val >> 4) & 0xFF
    return raw.hex()


class TestAdversarialBoundaries(unittest.TestCase):
    engines: list[tuple[str, Path]] = []

    @classmethod
    def setUpClass(cls) -> None:
        missing = [str(p) for p in (C11_BIN, GO_BIN) if not p.is_file()]
        if missing:
            raise AssertionError("verifier engines are not built: " + ", ".join(missing))
        cls.engines = [("c11", C11_BIN), ("go", GO_BIN)]
        if C11_ASAN_BIN.is_file():
            cls.engines.append(("c11_asan", C11_ASAN_BIN))
        elif os.environ.get("PQ_VERIFY_REQUIRE_ASAN") == "1":
            raise AssertionError(f"PQ_VERIFY_REQUIRE_ASAN=1 but {C11_ASAN_BIN} is missing")

    def run_batch_all(self, commands: list[str]) -> list[str]:
        payload = "\n".join(commands) + "\n"
        results: dict[str, list[str]] = {}
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        for name, bin_path in self.engines:
            proc = subprocess.run(
                [str(bin_path), "batch"],
                input=payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"engine {name} exited {proc.returncode}; stderr={proc.stderr!r}",
            )
            self.assertEqual(
                proc.stderr.strip(),
                "",
                f"engine {name} emitted unexpected stderr/sanitizer output: {proc.stderr!r}",
            )
            lines = proc.stdout.splitlines()
            self.assertEqual(
                len(lines),
                len(commands),
                f"engine {name} returned {len(lines)} lines for {len(commands)} commands",
            )
            results[name] = lines

        baseline = results["c11"]
        for name, lines in results.items():
            if name == "c11":
                continue
            for idx, (cmd, exp, got) in enumerate(zip(commands, baseline, lines)):
                self.assertEqual(
                    exp,
                    got,
                    f"C11 vs {name} mismatch at cmd #{idx} ({cmd[:80]}...): c11={exp[:80]!r} {name}={got[:80]!r}",
                )
        return baseline

    def test_ml_kem_adversarial_boundaries(self) -> None:
        d = bytes(range(1, 33)).hex()
        z = bytes(range(33, 65)).hex()
        m = bytes(range(65, 97)).hex()

        for alg, k, ek_len, dk_len, ct_len in ML_KEM_SPECS:
            with self.subTest(alg=alg):
                out = self.run_batch_all([f"KEM_KEYGEN {alg} {d} {z}"])
                self.assertTrue(out[0].startswith("OK "))
                _, ek, dk = out[0].split()
                self.assertEqual(len(ek), ek_len * 2)
                self.assertEqual(len(dk), dk_len * 2)

                enc_out = self.run_batch_all([f"KEM_ENCAP {alg} {ek} {m}"])
                self.assertTrue(enc_out[0].startswith("OK "))
                _, ct, ss = enc_out[0].split()
                self.assertEqual(len(ct), ct_len * 2)
                self.assertEqual(len(ss), 64)

                # Non-canonical ek coefficients (>= 3329) at first and last coefficient slots.
                ek_bad_first_3329 = _set_12bit_coeff(ek, 0, 3329)
                ek_bad_first_4095 = _set_12bit_coeff(ek, 0, 4095)
                ek_bad_odd_3329 = _set_12bit_coeff(ek, 1, 3329)
                ek_bad_last_3329 = _set_12bit_coeff(ek, k * 256 - 1, 3329)
                ek_bad_last_4095 = _set_12bit_coeff(ek, k * 256 - 1, 4095)

                # Tampered H(ek) inside dk (offset 768*k + 32)
                dk_bad_hash = _flip_byte(dk, 768 * k + 32, 0x80)
                # Tampered ciphertext bytes triggering deterministic implicit rejection
                ct_flip_head = _flip_byte(ct, 0, 0x01)
                ct_flip_mid = _flip_byte(ct, ct_len // 2, 0x40)
                ct_flip_tail = _flip_byte(ct, ct_len - 1, 0x80)

                cmds = [
                    f"KEM_EK_CHECK {alg} {ek}",
                    f"KEM_DK_CHECK {alg} {dk}",
                    f"KEM_DECAP {alg} {dk} {ct}",
                    f"KEM_EK_CHECK {alg} {ek_bad_first_3329}",
                    f"KEM_EK_CHECK {alg} {ek_bad_first_4095}",
                    f"KEM_EK_CHECK {alg} {ek_bad_odd_3329}",
                    f"KEM_EK_CHECK {alg} {ek_bad_last_3329}",
                    f"KEM_EK_CHECK {alg} {ek_bad_last_4095}",
                    f"KEM_ENCAP {alg} {ek_bad_first_3329} {m}",
                    f"KEM_EK_CHECK {alg} {ek[:-2]}",
                    f"KEM_EK_CHECK {alg} {ek}00",
                    f"KEM_EK_CHECK {alg} -",
                    f"KEM_DK_CHECK {alg} {dk_bad_hash}",
                    f"KEM_DK_CHECK {alg} {dk[:-2]}",
                    f"KEM_DK_CHECK {alg} {dk}00",
                    f"KEM_DK_CHECK {alg} -",
                    f"KEM_DECAP {alg} {dk_bad_hash} {ct}",
                    f"KEM_DECAP {alg} {dk} {ct[:-2]}",
                    f"KEM_DECAP {alg} {dk} {ct}00",
                    f"KEM_DECAP {alg} {dk} -",
                    f"KEM_DECAP {alg} {dk} {ct_flip_head}",
                    f"KEM_DECAP {alg} {dk} {ct_flip_mid}",
                    f"KEM_DECAP {alg} {dk} {ct_flip_tail}",
                ]
                res = self.run_batch_all(cmds)
                self.assertEqual(res[0], "PASS")
                self.assertEqual(res[1], "PASS")
                self.assertEqual(res[2], f"OK {ss}")
                for idx in range(3, 8):
                    self.assertEqual(res[idx], "FAIL", f"non-canonical ek check idx={idx}")
                self.assertEqual(res[8], "ERR")
                for idx in (9, 10, 11, 12, 13, 14, 15):
                    self.assertEqual(res[idx], "FAIL", f"malformed key idx={idx}")
                for idx in (16, 17, 18, 19):
                    self.assertEqual(res[idx], "ERR", f"malformed decap idx={idx}")
                # Implicit rejection: must succeed with deterministic K_bar != ss (and identical across C11/ASan/Go)
                for idx in (20, 21, 22):
                    self.assertTrue(res[idx].startswith("OK "))
                    k_bar = res[idx].split()[1]
                    self.assertEqual(len(k_bar), 64)
                    self.assertNotEqual(k_bar, ss)

    def test_ml_dsa_adversarial_boundaries(self) -> None:
        xi = bytes(range(10, 42)).hex()
        msg = b"adversarial boundary test payload".hex()
        mu_64 = bytes(range(64)).hex()
        ctx_255 = (b"C" * 255).hex()
        ctx_256 = (b"C" * 256).hex()

        for alg, k, l, omega, c_tilde_bytes, gbits, pk_len, sk_len, sig_len in ML_DSA_SPECS:
            with self.subTest(alg=alg):
                out = self.run_batch_all([f"DSA_KEYGEN {alg} {xi}"])
                self.assertTrue(out[0].startswith("OK "))
                _, pk, sk = out[0].split()
                self.assertEqual(len(pk), pk_len * 2)
                self.assertEqual(len(sk), sk_len * 2)

                sign_out = self.run_batch_all([
                    f"DSA_SIGN {alg} pure none {sk} {msg} {ctx_255} -",
                    f"DSA_SIGN {alg} pure none {sk} - - -",
                    f"DSA_SIGN {alg} internal_mu none {sk} {mu_64} - -",
                    f"DSA_SIGN {alg} prehash SHA2-256 {sk} {msg} {ctx_255} -",
                ])
                for s in sign_out:
                    self.assertTrue(s.startswith("OK "))
                sig_pure = sign_out[0].split()[1]
                sig_empty = sign_out[1].split()[1]
                sig_mu = sign_out[2].split()[1]
                sig_ph = sign_out[3].split()[1]
                self.assertEqual(len(sig_pure), sig_len * 2)

                # Construct malformed hint sections directly at the end of a real signature.
                hint_off = c_tilde_bytes + l * 32 * gbits
                self.assertEqual(hint_off + omega + k, sig_len)

                def with_hints(y_bytes: bytes) -> str:
                    raw = bytearray.fromhex(sig_pure)
                    raw[hint_off:] = y_bytes
                    return raw.hex()

                # (a) limit > omega
                y_gt_omega = bytearray(omega + k)
                y_gt_omega[omega] = omega + 1
                for i in range(1, k):
                    y_gt_omega[omega + i] = omega + 1
                # (b) limit == 255
                y_255 = bytearray(omega + k)
                y_255[omega + k - 1] = 255
                # (c) non-monotonic limits (limit[1] < limit[0])
                y_nonmono = bytearray(omega + k)
                y_nonmono[0], y_nonmono[1] = 3, 9
                y_nonmono[omega] = 2
                y_nonmono[omega + 1] = 1
                for i in range(2, k):
                    y_nonmono[omega + i] = 2
                # (d) duplicate hint indices within a polynomial
                y_dup = bytearray(omega + k)
                y_dup[0], y_dup[1] = 7, 7
                for i in range(k):
                    y_dup[omega + i] = 2
                # (e) unsorted (decreasing) hint indices within a polynomial
                y_unsorted = bytearray(omega + k)
                y_unsorted[0], y_unsorted[1] = 20, 10
                for i in range(k):
                    y_unsorted[omega + i] = 2
                # (f) non-zero trailing padding byte after idx=0
                y_nonzero_pad = bytearray(omega + k)
                y_nonzero_pad[omega - 1] = 1
                # (g) out-of-range z coefficient (gamma1 - z0 == 0 => z0 = gamma1 >= gamma1 - beta)
                raw_bad_z = bytearray.fromhex(sig_pure)
                for b_idx in range(c_tilde_bytes, c_tilde_bytes + 4):
                    raw_bad_z[b_idx] = 0x00
                sig_bad_z = raw_bad_z.hex()

                cmds = [
                    # Positive edge cases
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure}",
                    f"DSA_VERIFY {alg} pure none {pk} - - {sig_empty}",
                    f"DSA_VERIFY {alg} internal_mu none {pk} {mu_64} - {sig_mu}",
                    f"DSA_VERIFY {alg} prehash SHA2-256 {pk} {msg} {ctx_255} {sig_ph}",
                    # Context length 256 rejected
                    f"DSA_SIGN {alg} pure none {sk} {msg} {ctx_256} -",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_256} {sig_pure}",
                    # internal_mu wrong length rejected
                    f"DSA_SIGN {alg} internal_mu none {sk} {mu_64[:-2]} - -",
                    f"DSA_VERIFY {alg} internal_mu none {pk} {mu_64[:-2]} - {sig_mu}",
                    f"DSA_VERIFY {alg} internal_mu none {pk} {mu_64}00 - {sig_mu}",
                    # Invalid mode / hash rejected
                    f"DSA_VERIFY {alg} bogus none {pk} {msg} - {sig_pure}",
                    f"DSA_VERIFY {alg} prehash MD5 {pk} {msg} - {sig_pure}",
                    # Malformed hints & z
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_gt_omega)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_255)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_nonmono)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_dup)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_unsorted)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {with_hints(y_nonzero_pad)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_bad_z}",
                    # 1-bit flips in c_tilde, z, pk
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {_flip_byte(sig_pure, 0)}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {_flip_byte(sig_pure, c_tilde_bytes + 17)}",
                    f"DSA_VERIFY {alg} pure none {_flip_byte(pk, 0)} {msg} {ctx_255} {sig_pure}",
                    f"DSA_VERIFY {alg} pure none {_flip_byte(pk, pk_len - 1)} {msg} {ctx_255} {sig_pure}",
                    # Truncated / oversized / empty keys and signatures
                    f"DSA_VERIFY {alg} pure none {pk[:-2]} {msg} {ctx_255} {sig_pure}",
                    f"DSA_VERIFY {alg} pure none {pk}00 {msg} {ctx_255} {sig_pure}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure[:-2]}",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure}00",
                    f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx_255} -",
                ]
                res = self.run_batch_all(cmds)
                for idx in range(4):
                    self.assertEqual(res[idx], "PASS", f"positive case idx={idx}")
                self.assertEqual(res[4], "ERR")
                self.assertEqual(res[5], "FAIL")
                self.assertEqual(res[6], "ERR")
                for idx in range(7, len(cmds)):
                    self.assertEqual(res[idx], "FAIL", f"negative case idx={idx}")

    def test_slh_dsa_adversarial_boundaries(self) -> None:
        msg = b"slh-dsa boundary check".hex()
        ctx_255 = (b"S" * 255).hex()
        ctx_256 = (b"S" * 256).hex()

        for alg, n in SLH_DSA_SAMPLE:
            with self.subTest(alg=alg):
                sk_seed = bytes((i + 1) & 0xFF for i in range(n)).hex()
                sk_prf = bytes((i + 41) & 0xFF for i in range(n)).hex()
                pk_seed = bytes((i + 81) & 0xFF for i in range(n)).hex()
                kg = self.run_batch_all([f"SLH_KEYGEN {alg} {sk_seed} {sk_prf} {pk_seed}"])
                self.assertTrue(kg[0].startswith("OK "))
                _, pk, sk = kg[0].split()

                sg = self.run_batch_all([
                    f"SLH_SIGN {alg} pure none {sk} {msg} {ctx_255} -",
                    f"SLH_SIGN {alg} prehash SHA2-256 {sk} - - -",
                ])
                sig_pure = sg[0].split()[1]
                sig_ph = sg[1].split()[1]
                sig_bytes = len(sig_pure) // 2

                cmds = [
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure}",
                    f"SLH_VERIFY {alg} prehash SHA2-256 {pk} - - {sig_ph}",
                    f"SLH_SIGN {alg} pure none {sk} {msg} {ctx_256} -",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_256} {sig_pure}",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {_flip_byte(sig_pure, 0)}",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {_flip_byte(sig_pure, sig_bytes // 2)}",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {_flip_byte(sig_pure, sig_bytes - 1)}",
                    f"SLH_VERIFY {alg} pure none {_flip_byte(pk, 0)} {msg} {ctx_255} {sig_pure}",
                    f"SLH_VERIFY {alg} pure none {pk[:-2]} {msg} {ctx_255} {sig_pure}",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure[:-2]}",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} {sig_pure}00",
                    f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx_255} -",
                ]
                res = self.run_batch_all(cmds)
                self.assertEqual(res[0], "PASS")
                self.assertEqual(res[1], "PASS")
                self.assertEqual(res[2], "ERR")
                for idx in range(3, len(cmds)):
                    self.assertEqual(res[idx], "FAIL", f"slh negative idx={idx}")

    def test_protocol_malformed_inputs(self) -> None:
        cmds = [
            "UNKNOWN_OP foo bar",
            "KEM_KEYGEN ML-KEM-999 00 00",
            "KEM_KEYGEN ML-KEM-768 abc 00",
            "KEM_KEYGEN ML-KEM-768 zzzz 00",
            "KEM_EK_CHECK ML-KEM-768 abc",
            "KEM_EK_CHECK ML-KEM-768 gggg",
            "KEM_DK_CHECK ML-KEM-999 00",
            "DSA_KEYGEN ML-DSA-99 00",
            "DSA_VERIFY ML-DSA-65 pure none abc 00 - 00",
            "SLH_VERIFY SLH-DSA-BOGUS pure none 00 00 - 00",
            "KEM_ENCAP ML-KEM-768",
            "DSA_SIGN ML-DSA-65 pure none",
        ]
        res = self.run_batch_all(cmds)
        for idx, r in enumerate(res):
            self.assertIn(r, ("ERR", "FAIL"), f"malformed command idx={idx} got {r!r}")

    def test_der_spki_parser_rejects_truncation_and_malformed(self) -> None:
        mod = _load_sota_module()
        # Valid minimal SPKI: SEQUENCE { SEQUENCE { OID }, BIT STRING { 0x00, 0xaa, 0xbb, 0xcc } }
        alg_id = bytes([0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70])
        bit_str = bytes([0x03, 0x04, 0x00, 0xAA, 0xBB, 0xCC])
        valid = bytes([0x30, len(alg_id) + len(bit_str)]) + alg_id + bit_str
        self.assertEqual(mod._spki_raw_public_key(valid), b"\xaa\xbb\xcc")

        bad_inputs = [
            b"",
            b"\x30",
            b"\x30\x80\x00\x00",  # indefinite length
            b"\x30\x82\x01",      # truncated multi-byte length
            valid[:-1],           # truncated BIT STRING payload
            valid + b"\x00",      # trailing byte after outer SEQUENCE
            bytes([0x30, len(alg_id) + 4]) + alg_id + bytes([0x03, 0x03, 0x01, 0xAA, 0xBB]),  # unused bits != 0
            bytes([0x30, len(alg_id) + 2]) + alg_id + bytes([0x03, 0x00]),  # empty BIT STRING
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad.hex()}"):
                mod._spki_raw_public_key(bad)


if __name__ == "__main__":
    unittest.main()
