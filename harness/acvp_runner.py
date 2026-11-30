#!/usr/bin/env python3
"""NIST ACVP-Server Official FIPS 203 / 204 / 205 Test Vector Runner (2,103 vectors)."""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time


def hex_or_dash(h: str | None) -> str:
    if not h:
        return "-"
    return h.lower()


def build_acvp_commands(vectors_dir: Path) -> tuple[list[str], list[tuple[str, int, str]]]:
    """Return (batch_input_lines, expected_checks[(suite_name, tcId, expected_line_or_flag)])."""
    cmds: list[str] = []
    expected: list[tuple[str, int, str]] = []

    # 1. ML-KEM-keyGen-FIPS203
    d = json.loads((vectors_dir / "ML-KEM-keyGen-FIPS203.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"KEM_KEYGEN {ps} {t['d'].lower()} {t['z'].lower()}")
            expected.append(("ML-KEM-keyGen", t["tcId"], f"OK {t['ek'].lower()} {t['dk'].lower()}"))

    # 2. ML-KEM-encapDecap-FIPS203
    d = json.loads((vectors_dir / "ML-KEM-encapDecap-FIPS203.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        fn = g["function"]
        for t in g["tests"]:
            if fn == "encapsulation":
                cmds.append(f"KEM_ENCAP {ps} {t['ek'].lower()} {t['m'].lower()}")
                expected.append(("ML-KEM-encap", t["tcId"], f"OK {t['c'].lower()} {t['k'].lower()}"))
            elif fn == "decapsulation":
                cmds.append(f"KEM_DECAP {ps} {t['dk'].lower()} {t['c'].lower()}")
                expected.append(("ML-KEM-decap", t["tcId"], f"OK {t['k'].lower()}"))
            elif fn == "encapsulationKeyCheck":
                cmds.append(f"KEM_EK_CHECK {ps} {t['ek'].lower()}")
                expected.append(("ML-KEM-ekCheck", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))
            elif fn == "decapsulationKeyCheck":
                cmds.append(f"KEM_DK_CHECK {ps} {t['dk'].lower()}")
                expected.append(("ML-KEM-dkCheck", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))

    # 3. ML-DSA-keyGen-FIPS204
    d = json.loads((vectors_dir / "ML-DSA-keyGen-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"DSA_KEYGEN {ps} {t['seed'].lower()}")
            expected.append(("ML-DSA-keyGen", t["tcId"], f"OK {t['pk'].lower()} {t['sk'].lower()}"))

    # 4. ML-DSA-sigGen-FIPS204
    d = json.loads((vectors_dir / "ML-DSA-sigGen-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        ext_mu = g.get("externalMu", False) is True or str(g.get("externalMu")) == "True"
        prehash = g.get("preHash", "none")
        mode = "internal_mu" if (iface == "internal" and ext_mu) else ("internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure"))
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = hex_or_dash(t["mu"] if mode == "internal_mu" else t["message"])
            ctx_h = hex_or_dash(t.get("context"))
            rnd_h = hex_or_dash(t.get("rnd"))
            cmds.append(f"DSA_SIGN {ps} {mode} {halg} {t['sk'].lower()} {msg_h} {ctx_h} {rnd_h}")
            expected.append(("ML-DSA-sigGen", t["tcId"], f"OK {t['signature'].lower()}"))

    # 5. ML-DSA-sigVer-FIPS204
    d = json.loads((vectors_dir / "ML-DSA-sigVer-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        ext_mu = g.get("externalMu", False) is True or str(g.get("externalMu")) == "True"
        prehash = g.get("preHash", "none")
        mode = "internal_mu" if (iface == "internal" and ext_mu) else ("internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure"))
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = hex_or_dash(t["mu"] if mode == "internal_mu" else t["message"])
            ctx_h = hex_or_dash(t.get("context"))
            cmds.append(f"DSA_VERIFY {ps} {mode} {halg} {t['pk'].lower()} {msg_h} {ctx_h} {t['signature'].lower()}")
            expected.append(("ML-DSA-sigVer", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))

    # 6. SLH-DSA-keyGen-FIPS205
    d = json.loads((vectors_dir / "SLH-DSA-keyGen-FIPS205.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"SLH_KEYGEN {ps} {t['skSeed'].lower()} {t['skPrf'].lower()} {t['pkSeed'].lower()}")
            expected.append(("SLH-DSA-keyGen", t["tcId"], f"OK {t['pk'].lower()} {t['sk'].lower()}"))

    # 7. SLH-DSA-sigGen-FIPS205
    d = json.loads((vectors_dir / "SLH-DSA-sigGen-FIPS205.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        prehash = g.get("preHash", "none")
        mode = "internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure")
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = hex_or_dash(t["message"])
            ctx_h = hex_or_dash(t.get("context"))
            rnd_h = hex_or_dash(t.get("additionalRandomness"))
            cmds.append(f"SLH_SIGN {ps} {mode} {halg} {t['sk'].lower()} {msg_h} {ctx_h} {rnd_h}")
            expected.append(("SLH-DSA-sigGen", t["tcId"], f"OK {t['signature'].lower()}"))

    # 8. SLH-DSA-sigVer-FIPS205
    d = json.loads((vectors_dir / "SLH-DSA-sigVer-FIPS205.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        iface = g["signatureInterface"]
        prehash = g.get("preHash", "none")
        mode = "internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure")
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = hex_or_dash(t["message"])
            ctx_h = hex_or_dash(t.get("context"))
            cmds.append(f"SLH_VERIFY {ps} {mode} {halg} {t['pk'].lower()} {msg_h} {ctx_h} {t['signature'].lower()}")
            expected.append(("SLH-DSA-sigVer", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))

    return cmds, expected


def _exec_batch_slice(args: tuple[str, list[str]]) -> list[str]:
    bin_str, sub_cmds = args
    if not sub_cmds:
        return []
    proc = subprocess.run([bin_str, "batch"], input="\n".join(sub_cmds) + "\n", text=True, capture_output=True, check=True)
    return proc.stdout.splitlines()


def run_acvp_on_binary(bin_path: Path, vectors_dir: Path) -> dict:
    cmds, expected = build_acvp_commands(vectors_dir)
    t0 = time.perf_counter()
    # Interleave across 8 workers so slow SLH-DSA-*s sigGen vectors distribute evenly across CPU cores
    n_workers = 8
    buckets: list[list[str]] = [[] for _ in range(n_workers)]
    for idx, c in enumerate(cmds):
        buckets[idx % n_workers].append(c)
    with ProcessPoolExecutor(max_workers=n_workers) as ex:
        bucket_outs = list(ex.map(_exec_batch_slice, [(str(bin_path), b) for b in buckets]))
    lines = [""] * len(cmds)
    for w_idx, bout in enumerate(bucket_outs):
        for pos, val in enumerate(bout):
            lines[pos * n_workers + w_idx] = val
    elapsed_s = time.perf_counter() - t0
    if len(lines) != len(expected):
        raise RuntimeError(f"Output line count mismatch: got {len(lines)}, expected {len(expected)}")

    by_suite: dict[str, dict[str, int]] = {}
    failures: list[dict] = []
    passed = 0
    for idx, ((suite, tcid, exp), got) in enumerate(zip(expected, lines)):
        st = by_suite.setdefault(suite, {"passed": 0, "total": 0})
        st["total"] += 1
        if got.strip() == exp:
            st["passed"] += 1
            passed += 1
        else:
            if len(failures) < 10:
                failures.append({"index": idx, "suite": suite, "tcId": tcid, "cmd_prefix": cmds[idx][:80], "got_prefix": got[:80], "exp_prefix": exp[:80]})

    return {
        "binary": str(bin_path),
        "total": len(expected),
        "passed": passed,
        "failed": len(expected) - passed,
        "elapsed_s": round(elapsed_s, 3),
        "by_suite": by_suite,
        "failures_sample": failures,
    }


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: acvp_runner.py <binary> <vectors_dir>", file=sys.stderr)
        return 1
    res = run_acvp_on_binary(Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps(res, indent=2))
    return 0 if res["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
