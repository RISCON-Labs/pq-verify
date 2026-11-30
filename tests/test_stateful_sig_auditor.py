#!/usr/bin/env python3
"""Tests for tools/stateful_sig_auditor.py (NIST SP 800-208 state rules)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stateful_sig_auditor as mod  # noqa: E402


class TestStatefulSigAuditor(unittest.TestCase):
    def test_clean_monotonic_and_forward_reservation_skip_pass(self):
        records = [
            {"op": "SIGN", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 0, "next_q": 1},
            {"op": "SIGN", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 1, "next_q": 2},
            {"op": "RESERVE", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "next_q": 10},
            {"op": "SIGN", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 10, "next_q": 11},
            {"op": "VERIFY", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 0},
        ]
        res = mod.audit_log_records(records)
        self.assertEqual(res["status"], "CLEAN", res)
        self.assertEqual(res["violation_count"], 0)

    def test_leaf_reuse_detected(self):
        records = [
            {"op": "SIGN", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 5, "next_q": 6},
            {"op": "SIGN", "key_id": "k1", "algorithm": "LMS_SHA256_M32_H10", "q": 5, "next_q": 6},
        ]
        res = mod.audit_log_records(records)
        self.assertEqual(res["status"], "VIOLATION_DETECTED")
        self.assertGreater(res["violation_count"], 0)

    def test_state_rollback_and_overflow_detected(self):
        rollback = [
            {"op": "SIGN", "key_id": "k2", "algorithm": "XMSS-SHA2_10_256", "q": 20, "next_q": 21},
            {"op": "RESTORE", "key_id": "k2", "algorithm": "XMSS-SHA2_10_256", "next_q": 15},
            {"op": "SIGN", "key_id": "k2", "algorithm": "XMSS-SHA2_10_256", "q": 15, "next_q": 16},
        ]
        res_rb = mod.audit_log_records(rollback)
        self.assertEqual(res_rb["status"], "VIOLATION_DETECTED")

        overflow = [
            {"op": "SIGN", "key_id": "k3", "algorithm": "LMS_SHA256_M32_H5", "q": 32, "next_q": 33},
        ]
        res_ov = mod.audit_log_records(overflow)
        self.assertEqual(res_ov["status"], "VIOLATION_DETECTED")

    def test_cli_audit_jsonl(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "log.jsonl"
            p.write_text(
                json.dumps({"op": "SIGN", "key_id": "cli1", "algorithm": "LMS_SHA256_M32_H10", "q": 0}) + "\n"
                + json.dumps({"op": "SIGN", "key_id": "cli1", "algorithm": "LMS_SHA256_M32_H10", "q": 1}) + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tools" / "stateful_sig_auditor.py"), "audit", "--log", str(p)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "CLEAN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
