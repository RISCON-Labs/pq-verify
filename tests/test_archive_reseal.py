#!/usr/bin/env python3
"""Tests for tools/archive_reseal.py.

Every case runs against the two real verifier engines built from this repository.
There is no stand-in verifier: if an engine is missing, the tests fail.
All keys are throwaway test keys created in a temporary directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "archive_reseal.py"
C11_BIN = Path(os.environ.get("PQ_VERIFY_C11_BIN") or ROOT / "c11" / "build" / "pq_verify_c11")
GO_BIN = Path(os.environ.get("PQ_VERIFY_GO_BIN") or ROOT / "go" / "pq_verify_go")


def run_tool(*args: str, go_bin: Path = GO_BIN) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--c11-bin", str(C11_BIN), "--go-bin", str(go_bin), *args],
        text=True,
        capture_output=True,
    )


def canonical_bytes(obj: dict) -> bytes:
    """Same canonical form the tool hashes: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class TestArchiveReseal(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        missing = [str(p) for p in (C11_BIN, GO_BIN) if not p.is_file()]
        if missing:
            raise AssertionError(
                "verifier engines are not built: " + ", ".join(missing)
                + " (run `make -C c11` and `cd go && go build -o pq_verify_go .`)"
            )

    def test_reseal_chain_verify_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            keydir = tdp / "keys"
            doc1, doc2 = tdp / "doc1.txt", tdp / "doc2.txt"
            b1, b2 = b"archival record #1\n", b"archival record #2\n"
            doc1.write_bytes(b1)
            doc2.write_bytes(b2)
            env1, env2 = tdp / "doc1.reseal.json", tdp / "doc2.reseal.json"

            made = run_tool("keygen", "--out-dir", str(keydir))
            self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
            sec = next(keydir.glob("*sec*.json"))
            pub = next(keydir.glob("*pub*.json"))

            first = run_tool("reseal", "--file", str(doc1), "--sec-keyring", str(sec), "--out", str(env1))
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            self.assertEqual(doc1.read_bytes(), b1, "resealing must not change the original")

            second = run_tool("reseal", "--file", str(doc2), "--prev-envelope", str(env1),
                              "--sec-keyring", str(sec), "--out", str(env2))
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            self.assertEqual(doc2.read_bytes(), b2, "resealing must not change the original")

            def verify(file: Path = doc2, envelope: Path = env2, extra: tuple[str, ...] = (),
                       go_bin: Path = GO_BIN) -> subprocess.CompletedProcess:
                return run_tool("verify", "--file", str(file), "--envelope", str(envelope),
                                "--prev-envelope", str(env1), "--pinned-pub-keyring", str(pub), *extra,
                                go_bin=go_bin)

            # Valid chain: accepted, original hash reported, both engines agreed.
            good = verify()
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            out = json.loads(good.stdout)
            self.assertEqual(out["status"], "PASS")
            self.assertEqual(out["original_sha256"], hashlib.sha256(b2).hexdigest())
            self.assertTrue(out["c11_verified"])
            self.assertTrue(out["go_cross_verified"])
            self.assertEqual(sorted(out["verified_algorithms"]), ["ML-DSA-65", "SLH-DSA-SHAKE-128f"])

            # Original document changed: rejected.
            changed = tdp / "doc2_changed.txt"
            changed.write_bytes(b2 + b"!")
            res = verify(file=changed)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(json.loads(res.stdout)["status"], "FAIL")

            # One signature changed by one bit, with the envelope hash recomputed so that the only
            # thing left to catch it is the post-quantum verification itself.
            envelope = json.loads(env2.read_text(encoding="utf-8"))
            sig_hex = envelope["pqc_signatures"][0]["signature_hex"]
            envelope["pqc_signatures"][0]["signature_hex"] = format(int(sig_hex[0], 16) ^ 1, "x") + sig_hex[1:]
            body = {k: v for k, v in envelope.items() if k != "envelope_sha256"}
            envelope["envelope_sha256"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
            forged = tdp / "doc2.forged.reseal.json"
            forged.write_text(json.dumps(envelope), encoding="utf-8")
            res = verify(envelope=forged)
            self.assertNotEqual(res.returncode, 0)
            rejected = json.loads(res.stdout)
            self.assertEqual(rejected["status"], "FAIL")
            self.assertEqual(rejected["stage"], "pqc_verify_c11")

            # Second engine missing: rejected unless the caller says so explicitly with --skip-go,
            # and then the result says the cross-check did not happen.
            res = verify(go_bin=tdp / "no-such-engine")
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(json.loads(res.stdout)["stage"], "engine_go")
            res = verify(extra=("--skip-go",), go_bin=tdp / "no-such-engine")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(json.loads(res.stdout)["go_cross_verified"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
