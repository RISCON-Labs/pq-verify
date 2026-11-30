#!/usr/bin/env python3
"""Tests for tools/release_sign_pq.py.

Every case runs against the two real verifier engines built from this repository.
There is no stand-in verifier: if an engine is missing, the tests fail.
All keys are throwaway test keys created in a temporary directory.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "release_sign_pq.py"
C11_BIN = Path(os.environ.get("PQ_VERIFY_C11_BIN") or ROOT / "c11" / "build" / "pq_verify_c11")
GO_BIN = Path(os.environ.get("PQ_VERIFY_GO_BIN") or ROOT / "go" / "pq_verify_go")


def run_tool(*args: str, go_bin: Path = GO_BIN) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--c11-bin", str(C11_BIN), "--go-bin", str(go_bin), *args],
        text=True,
        capture_output=True,
    )


def verdict(proc: subprocess.CompletedProcess) -> dict:
    return json.loads(proc.stdout)


class TestReleaseSignPq(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        missing = [str(p) for p in (C11_BIN, GO_BIN) if not p.is_file()]
        if missing:
            raise AssertionError(
                "verifier engines are not built: " + ", ".join(missing)
                + " (run `make -C c11` and `cd go && go build -o pq_verify_go .`)"
            )

    def check_algorithm(self, pqc_alg: str) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            keydir = tdp / "keys"
            artifact = tdp / "release.tar.gz"
            original = b"release payload v1\n"
            artifact.write_bytes(original)
            classical_sig = tdp / "release.tar.gz.sig"
            pqsig = tdp / "release.tar.gz.pqsig.json"

            made = run_tool("keygen-test", "--pqc-alg", pqc_alg, "--out-dir", str(keydir))
            self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
            sec = keydir / "bundle.sec.json"
            pub = keydir / "bundle.pub.json"

            signed = run_tool("sign-classical-test", "--artifact", str(artifact), "--sec-bundle", str(sec),
                              "--out-sig", str(classical_sig))
            self.assertEqual(signed.returncode, 0, signed.stdout + signed.stderr)
            attached = run_tool("sign-detached", "--artifact", str(artifact), "--classical-sig", str(classical_sig),
                                "--sec-bundle", str(sec), "--out", str(pqsig))
            self.assertEqual(attached.returncode, 0, attached.stdout + attached.stderr)
            self.assertEqual(artifact.read_bytes(), original, "signing must not change the artifact")

            def verify(art: Path = artifact, csig: Path = classical_sig, side: Path = pqsig,
                       pinned: Path = pub, go_bin: Path = GO_BIN) -> subprocess.CompletedProcess:
                return run_tool("verify", "--artifact", str(art), "--classical-sig", str(csig),
                                "--pqsig", str(side), "--pinned-bundle", str(pinned), go_bin=go_bin)

            # Both signatures valid: accepted, and both engines agreed.
            good = verify()
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertEqual(verdict(good), {"status": "PASS", "reason": "HYBRID_DUAL_VERIFIED"})

            # Classical signature changed: rejected although the post-quantum signature is valid.
            bad_csig = tdp / "bad.sig"
            raw = bytearray(classical_sig.read_bytes())
            raw[0] ^= 0xFF
            bad_csig.write_bytes(bytes(raw))
            res = verify(csig=bad_csig)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(verdict(res)["status"], "REJECT")

            # Artifact changed: rejected.
            bad_artifact = tdp / "bad_release.tar.gz"
            bad_artifact.write_bytes(original + b"X")
            res = verify(art=bad_artifact)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(verdict(res)["status"], "REJECT")

            # Post-quantum signature changed by one bit: rejected by the engine
            # although the classical signature is valid. This is the case a stand-in cannot test.
            doc = json.loads(pqsig.read_text(encoding="utf-8"))
            sig_hex = doc["pqc_signature_hex"]
            doc["pqc_signature_hex"] = format(int(sig_hex[0], 16) ^ 1, "x") + sig_hex[1:]
            bad_pqsig = tdp / "bad.pqsig.json"
            bad_pqsig.write_text(json.dumps(doc), encoding="utf-8")
            res = verify(side=bad_pqsig)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(verdict(res), {"status": "REJECT", "reason": "pqc_c11_verify_rejected"})

            # Sidecar claims another algorithm than the pinned one: rejected as a downgrade.
            doc = json.loads(pqsig.read_text(encoding="utf-8"))
            doc["pqc_alg"] = "ML-DSA-44" if pqc_alg != "ML-DSA-44" else "ML-DSA-87"
            downgraded = tdp / "downgraded.pqsig.json"
            downgraded.write_text(json.dumps(doc), encoding="utf-8")
            res = verify(side=downgraded)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(verdict(res), {"status": "REJECT", "reason": "algorithm_downgrade_or_mismatch"})

            # Verifier pins a different key pair: rejected.
            other_keys = tdp / "other-keys"
            made = run_tool("keygen-test", "--pqc-alg", pqc_alg, "--out-dir", str(other_keys))
            self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
            res = verify(pinned=other_keys / "bundle.pub.json")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(verdict(res)["reason"],
                          {"classical_pubkey_fingerprint_mismatch", "pqc_pubkey_fingerprint_mismatch"})

            # Second engine missing: rejected. It must never pass on one engine alone.
            res = verify(go_bin=tdp / "no-such-engine")
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(verdict(res), {"status": "REJECT", "reason": "pqc_go_engine_missing"})

    def test_ml_dsa_65(self) -> None:
        self.check_algorithm("ML-DSA-65")

    def test_slh_dsa_shake_128f(self) -> None:
        self.check_algorithm("SLH-DSA-SHAKE-128f")


if __name__ == "__main__":
    unittest.main(verbosity=2)
