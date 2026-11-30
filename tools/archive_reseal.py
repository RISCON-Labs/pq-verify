#!/usr/bin/env python3
"""archive-reseal: Read-Only Post-Quantum Hash-Chain & Dual-Signature Archival Resealer.

Wraps legacy-signed documents/records in an append-only SHA-256 + SHA3-256 hash chain and configurable
post-quantum signatures (default: SLH-DSA-SHAKE-128f + ML-DSA-65 via pq-verify C11 & Go) WITHOUT modifying
a single byte of the original file or legacy signature.
Verifier outputs original document hash, wrapped UTC timestamp, chain status, and dual-engine PQC verification.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

# Both verifier engines are built from this repository (see README.md). Override with
# PQ_VERIFY_C11_BIN / PQ_VERIFY_GO_BIN or the --c11-bin / --go-bin options.
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_C11_BIN = Path(os.environ.get("PQ_VERIFY_C11_BIN") or REPO_ROOT / "c11" / "build" / "pq_verify_c11")
DEFAULT_GO_BIN = Path(os.environ.get("PQ_VERIFY_GO_BIN") or REPO_ROOT / "go" / "pq_verify_go")
GENESIS_CHAIN_HASH = "0" * 64
RESEAL_CTX_HEX = b"RISCON-ARCHIVE-RESEAL-V1".hex()


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_file_readonly(path: Path) -> tuple[str, str, int]:
    h2 = hashlib.sha256()
    h3 = hashlib.sha3_256()
    size = 0
    # Strictly read-only open
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h2.update(chunk)
            h3.update(chunk)
            size += len(chunk)
    return h2.hexdigest(), h3.hexdigest(), size


def _pq_batch(bin_path: Path, lines: list[str]) -> list[str]:
    proc = subprocess.run([str(bin_path), "batch"], input="\n".join(lines) + "\n", text=True, capture_output=True, check=True)
    return proc.stdout.splitlines()


def cmd_keygen(args: argparse.Namespace) -> int:
    c11 = Path(args.c11_bin)
    algs = [a.strip() for a in args.algs.split(",") if a.strip()]
    if not algs:
        print(json.dumps({"status": "FAIL", "stage": "keygen", "reason": "At least one PQC signature algorithm is required"}))
        return 1
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cmds = []
    for alg in algs:
        if alg.startswith("ML-DSA"):
            cmds.append(f"DSA_KEYGEN {alg} {os.urandom(32).hex()}")
        elif alg.startswith("SLH-DSA"):
            n = 16 if "128" in alg else (24 if "192" in alg else 32)
            cmds.append(f"SLH_KEYGEN {alg} {os.urandom(n).hex()} {os.urandom(n).hex()} {os.urandom(n).hex()}")
        else:
            raise ValueError(f"Unsupported PQC signature algorithm: {alg}")

    outs = _pq_batch(c11, cmds)
    pub_keys = []
    priv_keys = []
    for alg, line in zip(algs, outs):
        parts = line.strip().split()
        if len(parts) != 3 or parts[0] != "OK":
            raise RuntimeError(f"Keygen failed for {alg}: {line}")
        pk_sha3 = hashlib.sha3_256(bytes.fromhex(parts[1])).hexdigest()
        pub_keys.append({"algorithm": alg, "pub_hex": parts[1], "pubkey_sha3_256": pk_sha3})
        priv_keys.append({"algorithm": alg, "pub_hex": parts[1], "priv_hex": parts[2], "pubkey_sha3_256": pk_sha3})

    (out_dir / "reseal_keyring.pub.json").write_text(json.dumps({"schema": "riscon-archive-reseal-pub/v1", "keys": pub_keys}, indent=2) + "\n", encoding="utf-8")
    sec_p = out_dir / "reseal_keyring.sec.json"
    sec_p.write_text(json.dumps({"schema": "riscon-archive-reseal-sec-TEST-ONLY/v1", "keys": priv_keys}, indent=2) + "\n", encoding="utf-8")
    os.chmod(sec_p, 0o600)
    print(json.dumps({"status": "OK", "algorithms": algs, "key_count": len(pub_keys)}))
    return 0


def cmd_reseal(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.is_file():
        print(json.dumps({"status": "FAIL", "stage": "io", "reason": "Original file missing"}))
        return 1
    out_env = Path(args.out)
    forbid_same = [target.resolve(), Path(args.sec_keyring).resolve()]
    if args.legacy_sig:
        forbid_same.append(Path(args.legacy_sig).resolve())
    if args.prev_envelope:
        forbid_same.append(Path(args.prev_envelope).resolve())
    if out_env.resolve() in forbid_same:
        print(json.dumps({"status": "FAIL", "stage": "io", "reason": "Refusing to overwrite input/signature/keyring file"}))
        return 1
    if out_env.exists() and not getattr(args, "overwrite", False):
        print(json.dumps({"status": "FAIL", "stage": "io", "reason": "Output file already exists (pass --overwrite to replace an envelope)"}))
        return 1

    orig_sha256_before, orig_sha3_before, orig_size = hash_file_readonly(target)

    legacy_meta = None
    if args.legacy_sig:
        lp = Path(args.legacy_sig)
        l_sha2, l_sha3, l_sz = hash_file_readonly(lp)
        legacy_meta = {
            "filename": lp.name,
            "size": l_sz,
            "sha256": l_sha2,
            "sha3_256": l_sha3,
        }

    prev_hash = GENESIS_CHAIN_HASH
    chain_seq = 1
    if args.prev_envelope:
        prev_doc = json.loads(Path(args.prev_envelope).read_text(encoding="utf-8"))
        prev_hash = prev_doc["envelope_sha256"]
        chain_seq = int(prev_doc["payload"]["chain_seq"]) + 1

    wrapped_ts = args.timestamp_utc or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    payload = {
        "schema": "riscon-archive-reseal-envelope/v1",
        "chain_seq": chain_seq,
        "prev_envelope_sha256": prev_hash,
        "resealed_at_utc": wrapped_ts,
        "original_filename": target.name,
        "original_size": orig_size,
        "original_sha256": orig_sha256_before,
        "original_sha3_256": orig_sha3_before,
        "legacy_signature_binding": legacy_meta,
        "external_time_anchor_note": args.anchor_ref or "",
        "context_hex": RESEAL_CTX_HEX,
    }
    payload_bytes = canonical_bytes(payload)
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    payload_sha3_256 = hashlib.sha3_256(payload_bytes).hexdigest()

    sec_doc = json.loads(Path(args.sec_keyring).read_text(encoding="utf-8"))
    sign_cmds = []
    for k in sec_doc["keys"]:
        alg = k["algorithm"]
        op = "DSA_SIGN" if alg.startswith("ML-DSA") else "SLH_SIGN"
        sign_cmds.append(f"{op} {alg} pure none {k['priv_hex']} {payload_bytes.hex()} {RESEAL_CTX_HEX} -")

    outs = _pq_batch(Path(args.c11_bin), sign_cmds)
    sigs = []
    for k, r in zip(sec_doc["keys"], outs):
        parts = r.strip().split()
        if len(parts) != 2 or parts[0] != "OK":
            raise RuntimeError(f"Signing failed for {k['algorithm']}: {r}")
        sigs.append({
            "algorithm": k["algorithm"],
            "pubkey_sha3_256": k["pubkey_sha3_256"],
            "signature_hex": parts[1],
        })

    envelope_body = {
        "payload": payload,
        "payload_sha256": payload_sha256,
        "payload_sha3_256": payload_sha3_256,
        "pqc_signatures": sigs,
    }
    envelope_sha256 = hashlib.sha256(canonical_bytes(envelope_body)).hexdigest()
    full_envelope = {**envelope_body, "envelope_sha256": envelope_sha256}

    out_env.parent.mkdir(parents=True, exist_ok=True)
    out_env.write_text(json.dumps(full_envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Assert original untouched
    orig_sha256_after, _, _ = hash_file_readonly(target)
    assert orig_sha256_after == orig_sha256_before, "Original file mutated!"

    print(json.dumps({
        "status": "OK",
        "original_sha256": orig_sha256_before,
        "resealed_at_utc": wrapped_ts,
        "chain_seq": chain_seq,
        "envelope_sha256": envelope_sha256,
        "original_untouched": True,
    }, ensure_ascii=False))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.file)
    env_path = Path(args.envelope)
    pub_path = Path(args.pinned_pub_keyring)
    if not (target.is_file() and env_path.is_file() and pub_path.is_file()):
        print(json.dumps({"status": "FAIL", "stage": "io", "reason": "Missing target, envelope, or pinned keyring"}))
        return 1

    try:
        env_doc = json.loads(env_path.read_text(encoding="utf-8"))
        pub_doc = json.loads(pub_path.read_text(encoding="utf-8"))
        if not isinstance(env_doc, dict) or not isinstance(pub_doc, dict):
            raise ValueError("Non-object JSON")
        payload = env_doc["payload"]
        sigs = env_doc["pqc_signatures"]
        pinned_keys = pub_doc["keys"]
        if not isinstance(payload, dict) or not isinstance(sigs, list) or not isinstance(pinned_keys, list) or not pinned_keys:
            raise ValueError("Invalid structure")
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "stage": "parse", "reason": str(exc)}))
        return 1

    # 1. Recompute envelope hash & payload canonical hashes
    body_no_env_hash = {k: v for k, v in env_doc.items() if k != "envelope_sha256"}
    if hashlib.sha256(canonical_bytes(body_no_env_hash)).hexdigest() != env_doc.get("envelope_sha256"):
        print(json.dumps({"status": "FAIL", "stage": "envelope_hash", "reason": "envelope_sha256 mismatch"}))
        return 1

    payload_bytes = canonical_bytes(payload)
    if hashlib.sha256(payload_bytes).hexdigest() != env_doc.get("payload_sha256"):
        print(json.dumps({"status": "FAIL", "stage": "payload_hash", "reason": "payload_sha256 mismatch"}))
        return 1
    if hashlib.sha3_256(payload_bytes).hexdigest() != env_doc.get("payload_sha3_256"):
        print(json.dumps({"status": "FAIL", "stage": "payload_hash", "reason": "payload_sha3_256 mismatch"}))
        return 1
    if payload.get("context_hex") != RESEAL_CTX_HEX:
        print(json.dumps({"status": "FAIL", "stage": "context", "reason": "Invalid context_hex"}))
        return 1

    # 2. Verify original document bytes (read-only)
    orig_sha2, orig_sha3, orig_sz = hash_file_readonly(target)
    if orig_sz != payload.get("original_size") or orig_sha2 != payload.get("original_sha256") or orig_sha3 != payload.get("original_sha3_256"):
        print(json.dumps({"status": "FAIL", "stage": "original_hash", "reason": "Original document bytes do not match resealed hashes"}))
        return 1

    # 3. Verify optional legacy detached signature binding if supplied or required
    leg_bind = payload.get("legacy_signature_binding")
    if leg_bind is not None:
        if not isinstance(leg_bind, dict):
            print(json.dumps({"status": "FAIL", "stage": "legacy_sig", "reason": "Invalid legacy_signature_binding schema"}))
            return 1
        if not args.legacy_sig or not Path(args.legacy_sig).is_file():
            print(json.dumps({"status": "FAIL", "stage": "legacy_sig", "reason": "Envelope binds a legacy signature but --legacy-sig file is missing"}))
            return 1
        ls2, ls3, lsz = hash_file_readonly(Path(args.legacy_sig))
        if lsz != leg_bind.get("size") or ls2 != leg_bind.get("sha256") or ls3 != leg_bind.get("sha3_256"):
            print(json.dumps({"status": "FAIL", "stage": "legacy_sig", "reason": "Legacy signature file modified"}))
            return 1

    # 4. Verify optional previous chain envelope
    c_seq = payload.get("chain_seq")
    if not isinstance(c_seq, int) or isinstance(c_seq, bool) or c_seq < 1:
        print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Invalid chain_seq integer"}))
        return 1
    if args.prev_envelope:
        prev_p = Path(args.prev_envelope)
        if not prev_p.is_file():
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Previous envelope file missing"}))
            return 1
        prev_doc = json.loads(prev_p.read_text(encoding="utf-8"))
        if not isinstance(prev_doc, dict) or not isinstance(prev_doc.get("payload"), dict):
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Malformed previous envelope JSON"}))
            return 1
        # Verify previous envelope's own canonical hashes & schema integrity (R3 fix)
        prev_body_no_hash = {k: v for k, v in prev_doc.items() if k != "envelope_sha256"}
        if hashlib.sha256(canonical_bytes(prev_body_no_hash)).hexdigest() != prev_doc.get("envelope_sha256"):
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Previous envelope failed envelope_sha256 integrity check"}))
            return 1
        prev_pl_bytes = canonical_bytes(prev_doc["payload"])
        if hashlib.sha256(prev_pl_bytes).hexdigest() != prev_doc.get("payload_sha256") or hashlib.sha3_256(prev_pl_bytes).hexdigest() != prev_doc.get("payload_sha3_256"):
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Previous envelope failed payload hash integrity check"}))
            return 1
        prev_lb = prev_doc["payload"].get("legacy_signature_binding")
        if prev_lb is not None and not isinstance(prev_lb, dict):
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Previous envelope has invalid legacy_signature_binding"}))
            return 1
        prev_seq = prev_doc["payload"].get("chain_seq")
        if not isinstance(prev_seq, int) or isinstance(prev_seq, bool) or prev_seq < 1:
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Previous envelope has invalid chain_seq"}))
            return 1
        if payload.get("prev_envelope_sha256") != prev_doc.get("envelope_sha256") or c_seq != prev_seq + 1:
            print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "Broken prev_envelope_sha256 link or chain_seq"}))
            return 1
    elif c_seq > 1 and not args.allow_unlinked_chain:
        print(json.dumps({"status": "FAIL", "stage": "hash_chain", "reason": "chain_seq > 1 requires --prev-envelope"}))
        return 1

    # 5. Require ALL pinned keys in keyring to have valid matching signatures!
    sig_by_pin = {(s.get("algorithm"), s.get("pubkey_sha3_256")): s.get("signature_hex", "") for s in sigs if isinstance(s, dict)}
    verify_cmds = []
    verified_algs = []
    for pk in pinned_keys:
        if not isinstance(pk, dict) or not isinstance(pk.get("algorithm"), str) or not isinstance(pk.get("pub_hex"), str):
            print(json.dumps({"status": "FAIL", "stage": "key_pin", "reason": "Malformed entry in pinned keyring"}))
            return 1
        alg = pk["algorithm"]
        pk_hex = pk["pub_hex"]
        try:
            comp_sha3 = hashlib.sha3_256(bytes.fromhex(pk_hex)).hexdigest()
        except ValueError:
            print(json.dumps({"status": "FAIL", "stage": "key_pin", "reason": "Invalid hex in pinned pub_hex"}))
            return 1
        sig_hex = sig_by_pin.get((alg, comp_sha3))
        if not sig_hex:
            print(json.dumps({"status": "FAIL", "stage": "key_pin", "reason": f"Missing signature for pinned key ({alg}, {comp_sha3})"}))
            return 1
        op = "DSA_VERIFY" if alg.startswith("ML-DSA") else "SLH_VERIFY"
        verify_cmds.append(f"{op} {alg} pure none {pk_hex} {payload_bytes.hex()} {RESEAL_CTX_HEX} {sig_hex}")
        verified_algs.append(alg)

    c11_bin = Path(args.c11_bin)
    go_bin = Path(args.go_bin)
    if not c11_bin.exists():
        print(json.dumps({"status": "FAIL", "stage": "engine_c11", "reason": "C11 verifier missing"}))
        return 1
    out_c11 = _pq_batch(c11_bin, verify_cmds)
    if any(r.strip() != "PASS" for r in out_c11):
        print(json.dumps({"status": "FAIL", "stage": "pqc_verify_c11", "reason": "PQC signature rejected by C11 verifier"}))
        return 1

    go_ok = False
    if not args.skip_go:
        if not go_bin.exists():
            print(json.dumps({"status": "FAIL", "stage": "engine_go", "reason": "Go verifier missing"}))
            return 1
        out_go = _pq_batch(go_bin, verify_cmds)
        if any(r.strip() != "PASS" for r in out_go):
            print(json.dumps({"status": "FAIL", "stage": "pqc_verify_go", "reason": "PQC signature rejected by Go cross-verifier"}))
            return 1
        go_ok = True

    print(json.dumps({
        "status": "PASS",
        "original_filename": payload["original_filename"],
        "original_size": orig_sz,
        "original_sha256": orig_sha2,
        "original_sha3_256": orig_sha3,
        "resealed_at_utc": payload["resealed_at_utc"],
        "chain_seq": payload["chain_seq"],
        "prev_envelope_sha256": payload["prev_envelope_sha256"],
        "envelope_sha256": env_doc["envelope_sha256"],
        "verified_algorithms": verified_algs,
        "c11_verified": True,
        "go_cross_verified": go_ok,
    }, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only archival hash-chain + dual PQC resealer.")
    ap.add_argument("--c11-bin", default=str(DEFAULT_C11_BIN))
    ap.add_argument("--go-bin", default=str(DEFAULT_GO_BIN))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate ephemeral test PQC reseal keyring")
    p_kg.add_argument("--algs", default="SLH-DSA-SHAKE-128f,ML-DSA-65")
    p_kg.add_argument("--out-dir", required=True)

    p_rs = sub.add_parser("reseal", help="Wrap an original file (read-only) in a PQC hash-chain envelope")
    p_rs.add_argument("--file", required=True)
    p_rs.add_argument("--legacy-sig", default="")
    p_rs.add_argument("--prev-envelope", default="")
    p_rs.add_argument("--timestamp-utc", default="")
    p_rs.add_argument("--anchor-ref", default="")
    p_rs.add_argument("--sec-keyring", required=True)
    p_rs.add_argument("--out", required=True)
    p_rs.add_argument("--overwrite", action="store_true")

    p_vf = sub.add_parser("verify", help="Verify reseal envelope and output original hash + wrapped timestamp")
    p_vf.add_argument("--file", required=True)
    p_vf.add_argument("--envelope", required=True)
    p_vf.add_argument("--pinned-pub-keyring", required=True)
    p_vf.add_argument("--legacy-sig", default="")
    p_vf.add_argument("--prev-envelope", default="")
    p_vf.add_argument("--allow-unlinked-chain", action="store_true")
    p_vf.add_argument("--skip-go", action="store_true")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "keygen":
            return cmd_keygen(args)
        if args.cmd == "reseal":
            return cmd_reseal(args)
        return cmd_verify(args)
    except Exception as exc:
        print(json.dumps({"status": "FAIL", "stage": "error", "reason": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
