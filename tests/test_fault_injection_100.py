#!/usr/bin/env python3
"""Systematic 124-case deterministic fault-injection suite for pq-verify.

Executes 124 structured cryptographic fault injections across FIPS 203 (ML-KEM 512/768/1024),
FIPS 204 (ML-DSA 44/65/87), and FIPS 205 (SLH-DSA SHA2/SHAKE 128f/192s/256f) simultaneously
on C11, C11 ASan+UBSan, and Go engines.

Invariants enforced:
  1. Zero false accepts across all 124 fault cases (100% caught or implicit-rejected).
  2. Zero cross-engine verdict or output discrepancies (C11 == C11-ASan == Go).
  3. Zero sanitizer/stderr output and zero crashes.
"""
from __future__ import annotations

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
    ("ML-DSA-44", 4, 4, 80, 32, 18, 1312, 2560, 2420, "ML-DSA-65"),
    ("ML-DSA-65", 6, 5, 55, 48, 20, 1952, 4032, 3309, "ML-DSA-87"),
    ("ML-DSA-87", 8, 7, 75, 64, 20, 2592, 4896, 4627, "ML-DSA-44"),
)

SLH_DSA_SPECS = (
    ("SLH-DSA-SHA2-128f", 16),
    ("SLH-DSA-SHAKE-128f", 16),
    ("SLH-DSA-SHAKE-192s", 24),
    ("SLH-DSA-SHA2-256f", 32),
)


def _flip_byte(hex_str: str, idx: int, mask: int = 0x01) -> str:
    raw = bytearray.fromhex(hex_str)
    raw[idx % len(raw)] ^= mask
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


class TestSystematicFaultInjection124(unittest.TestCase):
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

    def run_batch_parity(self, commands: list[str]) -> list[str]:
        payload = "\n".join(commands) + "\n"
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        outputs: dict[str, list[str]] = {}
        for name, bin_path in self.engines:
            proc = subprocess.run(
                [str(bin_path), "batch"],
                input=payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=180,
            )
            self.assertEqual(proc.returncode, 0, f"{name} rc={proc.returncode} stderr={proc.stderr!r}")
            self.assertEqual(proc.stderr.strip(), "", f"{name} stderr={proc.stderr!r}")
            lines = proc.stdout.splitlines()
            self.assertEqual(len(lines), len(commands), f"{name} returned {len(lines)} != {len(commands)}")
            outputs[name] = lines

        base = outputs["c11"]
        for name, lines in outputs.items():
            if name == "c11":
                continue
            for idx, (exp, got) in enumerate(zip(base, lines)):
                self.assertEqual(exp, got, f"C11 vs {name} mismatch at idx={idx}: {exp[:64]} != {got[:64]}")
        return base

    def test_ml_kem_36_fault_injections(self) -> None:
        """36 ML-KEM fault cases (12 per parameter set: 4 non-canonical ek, 4 dk faults, 4 ct bit-flips)."""
        d = bytes((i * 7 + 3) & 0xFF for i in range(32)).hex()
        z = bytes((i * 11 + 5) & 0xFF for i in range(32)).hex()
        m = bytes((i * 13 + 9) & 0xFF for i in range(32)).hex()
        total_cases = 0

        for alg, k, _ek_len, dk_len, ct_len in ML_KEM_SPECS:
            _, ek, dk = self.run_batch_parity([f"KEM_KEYGEN {alg} {d} {z}"])[0].split()
            _, ct, ss = self.run_batch_parity([f"KEM_ENCAP {alg} {ek} {m}"])[0].split()

            ek_faults = [
                _set_12bit_coeff(ek, 0, 3329),
                _set_12bit_coeff(ek, 1, 3330),
                _set_12bit_coeff(ek, (k * 256) // 2, 4095),
                _set_12bit_coeff(ek, k * 256 - 1, 3329),
            ]
            dk_bad_h_head = _flip_byte(dk, 768 * k + 32, 0x01)
            dk_bad_h_tail = _flip_byte(dk, 768 * k + 63, 0x80)
            dk_bad_z = _flip_byte(dk, dk_len - 1, 0x01)
            dk_short = dk[:-2]

            ct_faults = [
                _flip_byte(ct, 0, 0x01),
                _flip_byte(ct, ct_len // 4, 0x10),
                _flip_byte(ct, ct_len // 2, 0x40),
                _flip_byte(ct, ct_len - 1, 0x80),
            ]

            cmds = (
                [f"KEM_EK_CHECK {alg} {e}" for e in ek_faults]
                + [
                    f"KEM_DK_CHECK {alg} {dk_bad_h_head}",
                    f"KEM_DK_CHECK {alg} {dk_bad_h_tail}",
                    f"KEM_DK_CHECK {alg} {dk_short}",
                    f"KEM_DECAP {alg} {dk_bad_z} {ct_faults[0]}",
                ]
                + [f"KEM_DECAP {alg} {dk} {c}" for c in ct_faults]
            )
            res = self.run_batch_parity(cmds)
            total_cases += len(cmds)
            # 4 non-canonical ek + 3 invalid dk must all FAIL
            for idx in range(7):
                self.assertEqual(res[idx], "FAIL", f"{alg} fault idx={idx}")
            # ct bit-flips must implicitly reject (OK K_bar != ss, deterministic across C11/ASan/Go)
            k_bar_mut_z = res[7].split()[1]
            self.assertNotEqual(k_bar_mut_z, ss)
            k_bars = []
            for idx in range(8, 12):
                self.assertTrue(res[idx].startswith("OK "), f"{alg} implicit reject idx={idx}")
                kb = res[idx].split()[1]
                self.assertEqual(len(kb), 64)
                self.assertNotEqual(kb, ss)
                k_bars.append(kb)
            # Flipping implicit-rejection seed z must change K_bar on the same corrupted ct
            self.assertNotEqual(k_bar_mut_z, k_bars[0])

        self.assertEqual(total_cases, 36)

    def test_ml_dsa_48_fault_injections(self) -> None:
        """48 ML-DSA fault cases (16 per parameter set across c_tilde, z, h, pk, msg, ctx, mode, cross-alg)."""
        xi = bytes((i * 5 + 17) & 0xFF for i in range(32)).hex()
        msg = b"RISCON Labs pq-verify v0.3.0 fault-injection payload".hex()
        ctx = b"riscon-fault-ctx-2026".hex()
        total_cases = 0

        for alg, k, l, omega, c_bytes, gbits, pk_len, _sk_len, sig_len, other_alg in ML_DSA_SPECS:
            _, pk, sk = self.run_batch_parity([f"DSA_KEYGEN {alg} {xi}"])[0].split()
            _, sig = self.run_batch_parity([f"DSA_SIGN {alg} pure none {sk} {msg} {ctx} -"])[0].split()
            self.assertEqual(self.run_batch_parity([f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {sig}"])[0], "PASS")

            z_off = c_bytes
            z_len = l * 32 * gbits
            hint_off = z_off + z_len

            cmds = [
                # 3 flips in c_tilde
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, 0, 0x01)}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, c_bytes // 2, 0x08)}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, c_bytes - 1, 0x80)}",
                # 3 flips in z vector
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, z_off, 0x01)}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, z_off + z_len // 2, 0x20)}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, hint_off - 1, 0x40)}",
                # 2 flips in hint section (payload + count table)
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, hint_off, 0x01)}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, sig_len - 1, 0x01)}",
                # 4 flips in public key (rho head/tail, t1 head/tail)
                f"DSA_VERIFY {alg} pure none {_flip_byte(pk, 0, 0x01)} {msg} {ctx} {sig}",
                f"DSA_VERIFY {alg} pure none {_flip_byte(pk, 31, 0x80)} {msg} {ctx} {sig}",
                f"DSA_VERIFY {alg} pure none {_flip_byte(pk, 32, 0x01)} {msg} {ctx} {sig}",
                f"DSA_VERIFY {alg} pure none {_flip_byte(pk, pk_len - 1, 0x80)} {msg} {ctx} {sig}",
                # 4 domain/message/context/cross-parameter faults
                f"DSA_VERIFY {alg} pure none {pk} {_flip_byte(msg, 0, 0x01)} {ctx} {sig}",
                f"DSA_VERIFY {alg} pure none {pk} {msg} {_flip_byte(ctx, 0, 0x01)} {sig}",
                f"DSA_VERIFY {alg} prehash SHA2-256 {pk} {msg} {ctx} {sig}",
                f"DSA_VERIFY {other_alg} pure none {pk} {msg} {ctx} {sig}",
            ]
            res = self.run_batch_parity(cmds)
            total_cases += len(cmds)
            for idx, verdict in enumerate(res):
                self.assertEqual(verdict, "FAIL", f"{alg} fault idx={idx} produced {verdict!r}")

        self.assertEqual(total_cases, 48)

    def test_slh_dsa_40_fault_injections(self) -> None:
        """40 SLH-DSA fault cases (10 per parameter set across R, FORS, Hypertree, PK.seed, PK.root, msg)."""
        msg = b"RISCON Labs SLH-DSA systematic fault injection".hex()
        ctx = b"slh-ctx-030".hex()
        total_cases = 0

        for alg, n in SLH_DSA_SPECS:
            sk_seed = bytes((i * 3 + 1) & 0xFF for i in range(n)).hex()
            sk_prf = bytes((i * 3 + 2) & 0xFF for i in range(n)).hex()
            pk_seed = bytes((i * 3 + 3) & 0xFF for i in range(n)).hex()
            _, pk, sk = self.run_batch_parity([f"SLH_KEYGEN {alg} {sk_seed} {sk_prf} {pk_seed}"])[0].split()
            _, sig = self.run_batch_parity([f"SLH_SIGN {alg} pure none {sk} {msg} {ctx} -"])[0].split()
            self.assertEqual(self.run_batch_parity([f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {sig}"])[0], "PASS")
            sig_len = len(sig) // 2

            cmds = [
                # R randomizer faults
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, 0, 0x01)}",
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, n - 1, 0x80)}",
                # FORS signature faults
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, n, 0x01)}",
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, sig_len // 6, 0x10)}",
                # Hypertree WOTS+ / auth path faults
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, sig_len // 2, 0x04)}",
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, (3 * sig_len) // 4, 0x20)}",
                f"SLH_VERIFY {alg} pure none {pk} {msg} {ctx} {_flip_byte(sig, sig_len - 1, 0x80)}",
                # PK.seed, PK.root, and message 1-bit faults
                f"SLH_VERIFY {alg} pure none {_flip_byte(pk, 0, 0x01)} {msg} {ctx} {sig}",
                f"SLH_VERIFY {alg} pure none {_flip_byte(pk, n, 0x01)} {msg} {ctx} {sig}",
                f"SLH_VERIFY {alg} pure none {pk} {_flip_byte(msg, len(msg) // 4, 0x01)} {ctx} {sig}",
            ]
            res = self.run_batch_parity(cmds)
            total_cases += len(cmds)
            for idx, verdict in enumerate(res):
                self.assertEqual(verdict, "FAIL", f"{alg} fault idx={idx} produced {verdict!r}")

        self.assertEqual(total_cases, 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
