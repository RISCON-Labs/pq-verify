#!/usr/bin/env python3
"""1,000,000-Input Randomized Differential Cross-Verifier between C11 and Go pq-verify engines."""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import time

KEM_PARAMS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
DSA_PARAMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLH_FAST_PARAMS = (
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-256f",
)
SLH_ALL_PARAMS = SLH_FAST_PARAMS + (
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-256s",
)


def _mutate_hex(h: str, rng: random.Random) -> str:
    b = bytearray.fromhex(h)
    n_flips = rng.choice((1, 1, 2, 4))
    for _ in range(n_flips):
        idx = rng.randrange(len(b))
        b[idx] ^= 1 << rng.randrange(8)
    return b.hex()


def _prepare_fixture_pool(bin_c11: str, seed: int) -> dict:
    """Generate valid test keys/ciphertexts/signatures (ephemeral test keys ONLY) for fast mutation."""
    rng = random.Random(seed)
    cmds: list[str] = []
    meta: list[tuple] = []

    for ps in KEM_PARAMS:
        for _ in range(4):
            d = rng.randbytes(32).hex()
            z = rng.randbytes(32).hex()
            cmds.append(f"KEM_KEYGEN {ps} {d} {z}")
            meta.append(("KEM_KP", ps))

    for ps in DSA_PARAMS:
        for _ in range(4):
            xi = rng.randbytes(32).hex()
            cmds.append(f"DSA_KEYGEN {ps} {xi}")
            meta.append(("DSA_KP", ps))

    slh_n = {"128": 16, "192": 24, "256": 32}
    for ps in SLH_ALL_PARAMS:
        nb = slh_n["128" if "128" in ps else ("192" if "192" in ps else "256")]
        sks = rng.randbytes(nb).hex()
        skp = rng.randbytes(nb).hex()
        pks = rng.randbytes(nb).hex()
        cmds.append(f"SLH_KEYGEN {ps} {sks} {skp} {pks}")
        meta.append(("SLH_KP", ps))

    out = subprocess.check_output([bin_c11, "batch"], input="\n".join(cmds) + "\n", text=True).splitlines()
    pool: dict = {"kem": {}, "dsa": {}, "slh": {}}
    sign_cmds: list[str] = []
    sign_meta: list[tuple] = []

    for (kind, ps), line in zip(meta, out):
        parts = line.split()
        assert parts[0] == "OK", f"Fixture keygen failed for {kind} {ps}: {line}"
        pk_h, sk_h = parts[1], parts[2]
        if kind == "KEM_KP":
            m_h = rng.randbytes(32).hex()
            sign_cmds.append(f"KEM_ENCAP {ps} {pk_h} {m_h}")
            sign_meta.append(("KEM", ps, pk_h, sk_h, m_h))
        elif kind == "DSA_KP":
            msg_h = rng.randbytes(48).hex()
            ctx_h = rng.randbytes(8).hex()
            sign_cmds.append(f"DSA_SIGN {ps} pure none {sk_h} {msg_h} {ctx_h} -")
            sign_meta.append(("DSA", ps, pk_h, sk_h, msg_h, ctx_h))
        elif kind == "SLH_KP":
            msg_h = rng.randbytes(32).hex()
            ctx_h = rng.randbytes(4).hex()
            sign_cmds.append(f"SLH_SIGN {ps} pure none {sk_h} {msg_h} {ctx_h} -")
            sign_meta.append(("SLH", ps, pk_h, sk_h, msg_h, ctx_h))

    sout = subprocess.check_output([bin_c11, "batch"], input="\n".join(sign_cmds) + "\n", text=True).splitlines()
    for sm, line in zip(sign_meta, sout):
        parts = line.split()
        assert parts[0] == "OK", f"Fixture sign/encap failed: {sm[0]} {sm[1]}"
        if sm[0] == "KEM":
            _, ps, ek_h, dk_h, m_h = sm
            pool["kem"].setdefault(ps, []).append({"ek": ek_h, "dk": dk_h, "m": m_h, "ct": parts[1], "k": parts[2]})
        elif sm[0] == "DSA":
            _, ps, pk_h, sk_h, msg_h, ctx_h = sm
            pool["dsa"].setdefault(ps, []).append({"pk": pk_h, "sk": sk_h, "msg": msg_h, "ctx": ctx_h, "sig": parts[1]})
        elif sm[0] == "SLH":
            _, ps, pk_h, sk_h, msg_h, ctx_h = sm
            pool["slh"].setdefault(ps, []).append({"pk": pk_h, "sk": sk_h, "msg": msg_h, "ctx": ctx_h, "sig": parts[1]})
    return pool


def _run_chunk(args: tuple) -> dict:
    chunk_id, bin_c11, bin_go, seed, n_kem, n_dsa, n_slh, pool = args
    rng = random.Random(seed)
    lines: list[str] = []

    # 1. ML-KEM randomized inputs (valid + tampered ct + non-canonical ek + tampered dk H(ek) + wrong len)
    for i in range(n_kem):
        ps = KEM_PARAMS[i % 3]
        fx = pool["kem"][ps][i % len(pool["kem"][ps])]
        mode = i % 6
        if mode == 0:
            lines.append(f"KEM_EK_CHECK {ps} {fx['ek']}")
        elif mode == 1:
            # Force 12-bit coeff >= 3329 (0xFFF) at random 3-byte block
            b = bytearray.fromhex(fx["ek"])
            off = rng.randrange(0, len(b) - 32, 3)
            b[off] = 0xFF
            b[off + 1] = (b[off + 1] & 0xF0) | 0x0F
            lines.append(f"KEM_EK_CHECK {ps} {b.hex()}")
        elif mode == 2:
            bad_dk = _mutate_hex(fx["dk"], rng) if (i & 1) else fx["dk"]
            lines.append(f"KEM_DK_CHECK {ps} {bad_dk}")
        elif mode == 3:
            m_rand = rng.randbytes(32).hex()
            lines.append(f"KEM_ENCAP {ps} {fx['ek']} {m_rand}")
        elif mode == 4:
            lines.append(f"KEM_DECAP {ps} {fx['dk']} {fx['ct']}")
        else:
            bad_ct = _mutate_hex(fx["ct"], rng)
            lines.append(f"KEM_DECAP {ps} {fx['dk']} {bad_ct}")

    # 2. ML-DSA randomized verification inputs (valid + bit-flipped sig + hint tamper + wrong msg/ctx + oversized ctx)
    for i in range(n_dsa):
        ps = DSA_PARAMS[i % 3]
        fx = pool["dsa"][ps][i % len(pool["dsa"][ps])]
        mode = i % 5
        if mode == 0:
            lines.append(f"DSA_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {fx['sig']}")
        elif mode == 1:
            lines.append(f"DSA_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {_mutate_hex(fx['sig'], rng)}")
        elif mode == 2:
            # Corrupt hint tail bytes specifically
            sb = bytearray.fromhex(fx["sig"])
            sb[-1 - rng.randrange(16)] ^= 0xFF
            lines.append(f"DSA_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {sb.hex()}")
        elif mode == 3:
            bad_msg = rng.randbytes(32).hex()
            lines.append(f"DSA_VERIFY {ps} pure none {fx['pk']} {bad_msg} {fx['ctx']} {fx['sig']}")
        else:
            long_ctx = ("aa" * 256) if (i & 1) else rng.randbytes(12).hex()
            lines.append(f"DSA_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {long_ctx} {fx['sig']}")

    # 3. SLH-DSA randomized verification inputs across all 12 parameter sets (weighted to fast sets + full coverage)
    for i in range(n_slh):
        ps = SLH_ALL_PARAMS[i % 12] if (i % 10 == 0) else SLH_FAST_PARAMS[i % 6]
        fx = pool["slh"][ps][0]
        mode = i % 4
        if mode == 0:
            lines.append(f"SLH_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {fx['sig']}")
        elif mode == 1:
            lines.append(f"SLH_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {_mutate_hex(fx['sig'], rng)}")
        elif mode == 2:
            bad_msg = rng.randbytes(24).hex()
            lines.append(f"SLH_VERIFY {ps} pure none {fx['pk']} {bad_msg} {fx['ctx']} {fx['sig']}")
        else:
            trunc_sig = fx["sig"][:-2]
            lines.append(f"SLH_VERIFY {ps} pure none {fx['pk']} {fx['msg']} {fx['ctx']} {trunc_sig}")

    payload = "\n".join(lines) + "\n"
    out_c = subprocess.check_output([bin_c11, "batch"], input=payload, text=True).splitlines()
    out_g = subprocess.check_output([bin_go, "batch"], input=payload, text=True).splitlines()

    if len(out_c) != len(lines) or len(out_g) != len(lines):
        raise RuntimeError(f"Chunk {chunk_id} line count mismatch: in={len(lines)} c11={len(out_c)} go={len(out_g)}")

    mismatches = 0
    first_diff = None
    h_c = hashlib.sha256()
    h_g = hashlib.sha256()
    pass_cnt = 0
    fail_cnt = 0
    ok_cnt = 0

    for idx, (lc, lg) in enumerate(zip(out_c, out_g)):
        h_c.update(lc.encode("ascii") + b"\n")
        h_g.update(lg.encode("ascii") + b"\n")
        if lc != lg:
            mismatches += 1
            if first_diff is None:
                first_diff = {"line": idx, "cmd": lines[idx][:100], "c11": lc[:100], "go": lg[:100]}
        if lc == "PASS":
            pass_cnt += 1
        elif lc == "FAIL":
            fail_cnt += 1
        elif lc.startswith("OK "):
            ok_cnt += 1

    return {
        "chunk_id": chunk_id,
        "count": len(lines),
        "mismatches": mismatches,
        "c11_sha256": h_c.hexdigest(),
        "go_sha256": h_g.hexdigest(),
        "pass_cnt": pass_cnt,
        "fail_cnt": fail_cnt,
        "ok_cnt": ok_cnt,
        "first_diff": first_diff,
    }


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: million_cross_verify.py <c11_bin> <go_bin> [total_count=1000000] [seed=20261130]", file=sys.stderr)
        return 1
    bin_c11 = sys.argv[1]
    bin_go = sys.argv[2]
    total = int(sys.argv[3]) if len(sys.argv) >= 4 else 1_000_000
    base_seed = int(sys.argv[4]) if len(sys.argv) >= 5 else 20261130

    t0 = time.perf_counter()
    pool = _prepare_fixture_pool(bin_c11, base_seed)

    n_chunks = 40
    per_chunk = total // n_chunks
    # Ratio: 55% ML-KEM, 40% ML-DSA, 5% SLH-DSA (50,000 full hash-tree verifications + 950,000 lattice KEM/DSA checks = 1,000,000)
    tasks = []
    assigned = 0
    for cid in range(n_chunks):
        cnt = per_chunk if cid < n_chunks - 1 else (total - assigned)
        assigned += cnt
        n_slh = max(1, cnt // 20)
        n_kem = (cnt - n_slh) // 2 + ((cnt - n_slh) & 1)
        n_dsa = cnt - n_slh - n_kem
        tasks.append((cid, bin_c11, bin_go, base_seed + 1000 + cid, n_kem, n_dsa, n_slh, pool))

    total_checked = 0
    total_mismatches = 0
    pass_cnt = 0
    fail_cnt = 0
    ok_cnt = 0
    first_diff = None
    transcript_hash = hashlib.sha256()

    results_by_id = {}
    with ProcessPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_run_chunk, t) for t in tasks]
        for fut in as_completed(futs):
            r = fut.result()
            results_by_id[r["chunk_id"]] = r

    for cid in range(n_chunks):
        r = results_by_id[cid]
        total_checked += r["count"]
        total_mismatches += r["mismatches"]
        pass_cnt += r["pass_cnt"]
        fail_cnt += r["fail_cnt"]
        ok_cnt += r["ok_cnt"]
        if first_diff is None and r["first_diff"] is not None:
            first_diff = r["first_diff"]
        transcript_hash.update(f"{cid}:{r['c11_sha256']}:{r['go_sha256']}\n".encode("ascii"))

    elapsed_s = time.perf_counter() - t0
    summary = {
        "total_inputs": total_checked,
        "mismatches": total_mismatches,
        "exact_match_rate": round((total_checked - total_mismatches) / total_checked, 8),
        "breakdown_outputs": {"OK_outputs": ok_cnt, "PASS_verdicts": pass_cnt, "FAIL_verdicts": fail_cnt},
        "combined_transcript_sha256": transcript_hash.hexdigest(),
        "elapsed_s": round(elapsed_s, 2),
        "throughput_ops_per_sec": round(total_checked / elapsed_s, 1),
        "first_diff": first_diff,
        "status": "PASS" if (total_checked == total and total_mismatches == 0) else "FAIL",
    }
    print(json.dumps(summary, indent=2))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
