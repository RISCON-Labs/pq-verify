#!/usr/bin/env python3
"""release-sign-pq: Detached Hybrid Release Signature Tool & Fail-Closed Dual Verifier.

Leaves existing classical release artifacts and .sig files untouched byte-for-byte,
attaches a sidecar .pqsig.json (ML-DSA and/or SLH-DSA), and requires BOTH classical
(strict RFC 8032 Ed25519) AND post-quantum signatures (verified by pq_verify_c11 + pq_verify_go)
against caller-pinned public keys to pass.
"""
from __future__ import annotations

import argparse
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
OPENSSL_BIN = os.environ.get("OPENSSL_BIN") or (
    "/opt/homebrew/bin/openssl" if os.path.exists("/opt/homebrew/bin/openssl") else "openssl"
)

RELEASE_CTX_HEX = b"RISCON-RELEASE-HYBRID-V1".hex()
ED25519_P = (1 << 255) - 19
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

# RFC 8032 /libsodium canonical encodings of small-order Curve25519/Edwards25519 torsion points
ED25519_SMALL_ORDER_HEX = frozenset({
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
})

SUPPORTED_PQC_ALGS = frozenset({
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
})


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _run_pq_batch(bin_path: Path, cmd_line: str) -> str:
    proc = subprocess.run([str(bin_path), "batch"], input=cmd_line + "\n", text=True, capture_output=True, check=True)
    lines = proc.stdout.splitlines()
    return lines[0].strip() if lines else "ERR"


def ed25519_strict_guard(pub_raw: bytes, sig_raw: bytes) -> tuple[bool, str]:
    """Enforce RFC 8032 strict verification rules (reject small-order points, y >= p, S >= L)."""
    if len(pub_raw) != 32 or len(sig_raw) != 64:
        return False, "invalid_ed25519_length"
    if pub_raw.hex() in ED25519_SMALL_ORDER_HEX:
        return False, "small_order_pubkey"
    r_bytes = sig_raw[:32]
    s_bytes = sig_raw[32:]
    if r_bytes.hex() in ED25519_SMALL_ORDER_HEX:
        return False, "small_order_R"
    y_pub = int.from_bytes(pub_raw, "little") & ((1 << 255) - 1)
    y_r = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
    if y_pub >= ED25519_P or y_r >= ED25519_P:
        return False, "non_canonical_point_y_ge_p"
    s_int = int.from_bytes(s_bytes, "little")
    if s_int >= ED25519_L:
        return False, "non_canonical_scalar_S_ge_L"
    return True, "ok"


def _ed25519_spki_pem_from_raw(pub32: bytes) -> str:
    import base64
    spki_der = bytes.fromhex("302a300506032b6570032100") + pub32
    b64 = base64.b64encode(spki_der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def _ed25519_pkcs8_pem_from_seed(seed32: bytes) -> str:
    import base64
    p8_der = bytes.fromhex("302e020100300506032b657004220420") + seed32
    b64 = base64.b64encode(p8_der).decode("ascii")
    hdr = "-----BEGIN " + "PRIVATE KEY-----"
    ftr = "-----END " + "PRIVATE KEY-----"
    return f"{hdr}\n{b64}\n{ftr}\n"


def ed25519_keygen_ephemeral() -> tuple[str, str]:
    seed32 = os.urandom(32)
    pem_priv = _ed25519_pkcs8_pem_from_seed(seed32)
    der_pub = subprocess.check_output(
        [OPENSSL_BIN, "pkey", "-pubout", "-outform", "DER"],
        input=pem_priv.encode("ascii"),
        stderr=subprocess.DEVNULL,
    )
    if len(der_pub) != 44:
        raise RuntimeError("Unexpected Ed25519 SPKI DER length")
    return der_pub[12:].hex(), seed32.hex()


def ed25519_sign_raw(seed_hex: str, data_path: Path, out_sig_path: Path) -> None:
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
        tf.write(_ed25519_pkcs8_pem_from_seed(seed))
        kpath = Path(tf.name)
    try:
        subprocess.run(
            [OPENSSL_BIN, "pkeyutl", "-sign", "-inkey", str(kpath), "-rawin", "-in", str(data_path), "-out", str(out_sig_path)],
            check=True,
            capture_output=True,
        )
    finally:
        kpath.unlink(missing_ok=True)


def ed25519_verify_strict(pub_raw_hex: str, data_path: Path, sig_bytes: bytes) -> tuple[bool, str]:
    try:
        pub_raw = bytes.fromhex(pub_raw_hex)
    except ValueError:
        return False, "malformed_classical_pubkey_hex"
    ok_g, reason = ed25519_strict_guard(pub_raw, sig_bytes)
    if not ok_g:
        return False, reason

    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf_pub, \
         tempfile.NamedTemporaryFile("wb", suffix=".sig", delete=False) as tf_sig:
        tf_pub.write(_ed25519_spki_pem_from_raw(pub_raw))
        pub_p = Path(tf_pub.name)
        tf_sig.write(sig_bytes)
        sig_p = Path(tf_sig.name)
    try:
        proc = subprocess.run(
            [OPENSSL_BIN, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(data_path), "-sigfile", str(sig_p)],
            capture_output=True,
        )
        return (proc.returncode == 0), ("ok" if proc.returncode == 0 else "ed25519_signature_mismatch")
    finally:
        pub_p.unlink(missing_ok=True)
        sig_p.unlink(missing_ok=True)


def build_pqsig_transcript(meta: dict) -> bytes:
    fields = {
        "schema": meta["schema"],
        "artifact_size": meta["artifact_size"],
        "artifact_sha256": meta["artifact_sha256"],
        "artifact_sha3_256": meta["artifact_sha3_256"],
        "classical_alg": meta["classical_alg"],
        "classical_sig_sha256": meta["classical_sig_sha256"],
        "classical_sig_sha3_256": meta["classical_sig_sha3_256"],
        "classical_pubkey_sha3_256": meta["classical_pubkey_sha3_256"],
        "pqc_alg": meta["pqc_alg"],
        "pqc_pubkey_sha3_256": meta["pqc_pubkey_sha3_256"],
        "context_hex": meta["context_hex"],
    }
    return canonical_bytes(fields)


def cmd_keygen_test(args: argparse.Namespace) -> int:
    pqc_alg = args.pqc_alg
    if pqc_alg not in SUPPORTED_PQC_ALGS:
        print(f"Unsupported PQC algorithm: {pqc_alg}", file=sys.stderr)
        return 1
    ed_pub_hex, ed_seed_hex = ed25519_keygen_ephemeral()
    c11_bin = Path(args.c11_bin)
    if pqc_alg.startswith("ML-DSA"):
        xi = os.urandom(32).hex()
        res = _run_pq_batch(c11_bin, f"DSA_KEYGEN {pqc_alg} {xi}")
    else:
        n = 16 if "128" in pqc_alg else (24 if "192" in pqc_alg else 32)
        res = _run_pq_batch(c11_bin, f"SLH_KEYGEN {pqc_alg} {os.urandom(n).hex()} {os.urandom(n).hex()} {os.urandom(n).hex()}")

    parts = res.split()
    if len(parts) != 3 or parts[0] != "OK":
        print(f"PQC keygen failed: {res}", file=sys.stderr)
        return 1
    pqc_pub, pqc_priv = parts[1], parts[2]

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    pub_bundle = {
        "schema": "riscon-release-hybrid-pubbundle/v1",
        "ephemeral_test_only": True,
        "classical_alg": "Ed25519",
        "classical_pub_hex": ed_pub_hex,
        "pqc_alg": pqc_alg,
        "pqc_pub_hex": pqc_pub,
    }
    sec_bundle = {
        "schema": "riscon-release-hybrid-secbundle/v1",
        "ephemeral_test_only": True,
        "classical_alg": "Ed25519",
        "classical_pub_hex": ed_pub_hex,
        "classical_seed_hex": ed_seed_hex,
        "pqc_alg": pqc_alg,
        "pqc_pub_hex": pqc_pub,
        "pqc_priv_hex": pqc_priv,
    }
    (out_dir / "bundle.pub.json").write_text(json.dumps(pub_bundle, indent=2) + "\n", encoding="utf-8")
    (out_dir / "bundle.sec.json").write_text(json.dumps(sec_bundle, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "OK", "pqc_alg": pqc_alg, "out_dir": str(out_dir)}))
    return 0


def cmd_sign_classical_test(args: argparse.Namespace) -> int:
    sec = json.loads(Path(args.sec_bundle).read_text(encoding="utf-8"))
    ed25519_sign_raw(sec["classical_seed_hex"], Path(args.artifact), Path(args.out_sig))
    print(json.dumps({"status": "OK", "classical_sig": args.out_sig}))
    return 0


def cmd_sign_detached(args: argparse.Namespace) -> int:
    art_p = Path(args.artifact)
    csig_p = Path(args.classical_sig)
    sec = json.loads(Path(args.sec_bundle).read_text(encoding="utf-8"))

    art_bytes = art_p.read_bytes()
    csig_bytes = csig_p.read_bytes()
    pqc_alg = sec["pqc_alg"]
    if pqc_alg not in SUPPORTED_PQC_ALGS:
        print(json.dumps({"status": "FAIL", "reason": "unsupported_pqc_alg"}))
        return 1

    pqsig_doc = {
        "schema": "riscon-release-pqsig/v1",
        "artifact_size": len(art_bytes),
        "artifact_sha256": hashlib.sha256(art_bytes).hexdigest(),
        "artifact_sha3_256": hashlib.sha3_256(art_bytes).hexdigest(),
        "classical_alg": "Ed25519",
        "classical_sig_sha256": hashlib.sha256(csig_bytes).hexdigest(),
        "classical_sig_sha3_256": hashlib.sha3_256(csig_bytes).hexdigest(),
        "classical_pubkey_sha3_256": hashlib.sha3_256(bytes.fromhex(sec["classical_pub_hex"])).hexdigest(),
        "pqc_alg": pqc_alg,
        "pqc_pubkey_sha3_256": hashlib.sha3_256(bytes.fromhex(sec["pqc_pub_hex"])).hexdigest(),
        "context_hex": RELEASE_CTX_HEX,
    }
    tr_hex = build_pqsig_transcript(pqsig_doc).hex()
    op = "DSA_SIGN" if pqc_alg.startswith("ML-DSA") else "SLH_SIGN"
    res = _run_pq_batch(Path(args.c11_bin), f"{op} {pqc_alg} pure none {sec['pqc_priv_hex']} {tr_hex} {RELEASE_CTX_HEX} -")
    if not res.startswith("OK "):
        print(json.dumps({"status": "FAIL", "reason": "pqc_sign_failed"}))
        return 1
    pqsig_doc["pqc_signature_hex"] = res.split()[1]
    Path(args.out).write_text(json.dumps(pqsig_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "OK", "pqsig": args.out, "pqc_alg": pqc_alg}))
    return 0


def verify_hybrid_release(
    artifact_path: Path,
    classical_sig_path: Path,
    pqsig_path: Path,
    pinned_bundle_path: Path,
    c11_bin: Path = DEFAULT_C11_BIN,
    go_bin: Path = DEFAULT_GO_BIN,
) -> tuple[bool, str]:
    """Verify BOTH classical Ed25519 signature AND detached PQC signature against caller-pinned keys."""
    if not artifact_path.exists():
        return False, "missing_artifact"
    if not classical_sig_path.exists():
        return False, "missing_classical_sig"
    if not pqsig_path.exists():
        return False, "missing_pqsig_sidecar"
    if not pinned_bundle_path.exists():
        return False, "missing_pinned_bundle"

    try:
        pinned = json.loads(pinned_bundle_path.read_text(encoding="utf-8"))
        pqdoc = json.loads(pqsig_path.read_text(encoding="utf-8"))
    except Exception:
        return False, "malformed_json_metadata"

    if pqdoc.get("schema") != "riscon-release-pqsig/v1":
        return False, "invalid_pqsig_schema"
    if pqdoc.get("context_hex") != RELEASE_CTX_HEX:
        return False, "invalid_domain_context"

    pinned_pqc_alg = pinned.get("pqc_alg")
    if pinned_pqc_alg not in SUPPORTED_PQC_ALGS:
        return False, "unsupported_pinned_pqc_alg"
    if pqdoc.get("pqc_alg") != pinned_pqc_alg:
        return False, "algorithm_downgrade_or_mismatch"
    if pqdoc.get("classical_alg") != "Ed25519" or pinned.get("classical_alg") != "Ed25519":
        return False, "classical_alg_mismatch"

    try:
        pinned_ed_pub = bytes.fromhex(pinned["classical_pub_hex"])
        pinned_pqc_pub = bytes.fromhex(pinned["pqc_pub_hex"])
    except Exception:
        return False, "malformed_pinned_pubkey_hex"

    if pqdoc.get("classical_pubkey_sha3_256") != hashlib.sha3_256(pinned_ed_pub).hexdigest():
        return False, "classical_pubkey_fingerprint_mismatch"
    if pqdoc.get("pqc_pubkey_sha3_256") != hashlib.sha3_256(pinned_pqc_pub).hexdigest():
        return False, "pqc_pubkey_fingerprint_mismatch"

    art_bytes = artifact_path.read_bytes()
    csig_bytes = classical_sig_path.read_bytes()

    if pqdoc.get("artifact_size") != len(art_bytes):
        return False, "artifact_size_mismatch"
    if pqdoc.get("artifact_sha256") != hashlib.sha256(art_bytes).hexdigest():
        return False, "artifact_sha256_mismatch"
    if pqdoc.get("artifact_sha3_256") != hashlib.sha3_256(art_bytes).hexdigest():
        return False, "artifact_sha3_256_mismatch"
    if pqdoc.get("classical_sig_sha256") != hashlib.sha256(csig_bytes).hexdigest():
        return False, "classical_sig_sha256_binding_mismatch"
    if pqdoc.get("classical_sig_sha3_256") != hashlib.sha3_256(csig_bytes).hexdigest():
        return False, "classical_sig_sha3_256_binding_mismatch"

    # Gate 1: Classical Ed25519 strict verification
    ed_ok, ed_reason = ed25519_verify_strict(pinned["classical_pub_hex"], artifact_path, csig_bytes)
    if not ed_ok:
        return False, f"classical_verify_failed:{ed_reason}"

    # Gate 2: Post-Quantum verification across BOTH independent pq-verify engines (C11 & Go)
    pqc_sig_hex = pqdoc.get("pqc_signature_hex", "")
    if not isinstance(pqc_sig_hex, str) or not pqc_sig_hex or (len(pqc_sig_hex) & 1) != 0:
        return False, "malformed_pqc_signature_hex"
    try:
        bytes.fromhex(pqc_sig_hex)
    except ValueError:
        return False, "non_hex_pqc_signature"

    tr_hex = build_pqsig_transcript(pqdoc).hex()
    vop = "DSA_VERIFY" if pinned_pqc_alg.startswith("ML-DSA") else "SLH_VERIFY"
    cmd = f"{vop} {pinned_pqc_alg} pure none {pinned['pqc_pub_hex']} {tr_hex} {RELEASE_CTX_HEX} {pqc_sig_hex}"

    # Fail closed: a missing or crashing engine is a rejection, never a silent single-engine pass.
    if not c11_bin.is_file():
        return False, "pqc_c11_engine_missing"
    if not go_bin.is_file():
        return False, "pqc_go_engine_missing"

    try:
        res_c11 = _run_pq_batch(c11_bin, cmd)
    except (subprocess.CalledProcessError, OSError):
        return False, "pqc_c11_engine_error"
    if res_c11 != "PASS":
        return False, "pqc_c11_verify_rejected"

    try:
        res_go = _run_pq_batch(go_bin, cmd)
    except (subprocess.CalledProcessError, OSError):
        return False, "pqc_go_engine_error"
    if res_go != "PASS":
        return False, "pqc_go_verify_rejected"

    return True, "HYBRID_DUAL_VERIFIED"


def cmd_verify(args: argparse.Namespace) -> int:
    ok, reason = verify_hybrid_release(
        Path(args.artifact),
        Path(args.classical_sig),
        Path(args.pqsig),
        Path(args.pinned_bundle),
        Path(args.c11_bin),
        Path(args.go_bin),
    )
    print(json.dumps({"status": "PASS" if ok else "REJECT", "reason": reason}, ensure_ascii=False))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Hybrid Classical + PQC Detached Release Signer & Verifier")
    ap.add_argument("--c11-bin", default=str(DEFAULT_C11_BIN))
    ap.add_argument("--go-bin", default=str(DEFAULT_GO_BIN))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen-test", help="Generate ephemeral test hybrid key bundle")
    p_kg.add_argument("--pqc-alg", default="ML-DSA-65")
    p_kg.add_argument("--out-dir", required=True)

    p_sc = sub.add_parser("sign-classical-test", help="Sign test artifact with ephemeral Ed25519 key")
    p_sc.add_argument("--artifact", required=True)
    p_sc.add_argument("--sec-bundle", required=True)
    p_sc.add_argument("--out-sig", required=True)

    p_sd = sub.add_parser("sign-detached", help="Create detached .pqsig.json sidecar over artifact + classical .sig")
    p_sd.add_argument("--artifact", required=True)
    p_sd.add_argument("--classical-sig", required=True)
    p_sd.add_argument("--sec-bundle", required=True)
    p_sd.add_argument("--out", required=True)

    p_vf = sub.add_parser("verify", help="Verify BOTH classical and PQC signatures against pinned bundle")
    p_vf.add_argument("--artifact", required=True)
    p_vf.add_argument("--classical-sig", required=True)
    p_vf.add_argument("--pqsig", required=True)
    p_vf.add_argument("--pinned-bundle", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "keygen-test":
        return cmd_keygen_test(args)
    if args.cmd == "sign-classical-test":
        return cmd_sign_classical_test(args)
    if args.cmd == "sign-detached":
        return cmd_sign_detached(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
