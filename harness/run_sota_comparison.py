#!/usr/bin/env python3
"""4-Way Cross-Implementation Benchmark & Interoperability Harness:
   (1) pq_verify_c11 (Clean-room ISO C11, Gemini 4 Carbon)
   (2) pq_verify_go  (Clean-room Pure Go, Claude Sonnet 5.5)
   (3) liboqs        (external C reference library, via harness/sota_compare.c)
   (4) OpenSSL       (external production library, via the `openssl` command line)

The OpenSSL part needs an `openssl` that implements ML-DSA and SLH-DSA (3.5 or later).
It is skipped, and reported as skipped, when the installed `openssl` does not.
Set OPENSSL_BIN to choose a specific binary.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

OPENSSL_INTEROP_ALGS = ("ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f")


def _bench_batch(bin_path: str, line: str, iters: int) -> tuple[str, float]:
    payload = (line + "\n") * iters
    t0 = time.perf_counter()
    out = subprocess.check_output([bin_path, "batch"], input=payload, text=True).splitlines()
    us = ((time.perf_counter() - t0) * 1e6) / iters
    return out[0].strip(), round(us, 2)


def _find_openssl() -> str | None:
    cand = os.environ.get("OPENSSL_BIN") or shutil.which("openssl")
    return cand if cand and Path(cand).exists() else None


def _openssl_supports_pqc(openssl_bin: str) -> bool:
    try:
        listed = subprocess.run(
            [openssl_bin, "list", "-signature-algorithms"], text=True, capture_output=True, check=True
        ).stdout.upper()
    except (subprocess.CalledProcessError, OSError):
        return False
    return "ML-DSA" in listed and "SLH-DSA" in listed


def _der_tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """Read one DER tag-length header at `off`. Returns (tag, value offset, value length)."""
    if off < 0 or off + 2 > len(buf):
        raise ValueError("DER: truncated tag/length header")
    tag, first = buf[off], buf[off + 1]
    off += 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0:
            raise ValueError("DER: indefinite length is not allowed")
        if off + n > len(buf):
            raise ValueError("DER: truncated multi-byte length")
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    else:
        length = first
    if off + length > len(buf):
        raise ValueError("DER: value length exceeds buffer")
    return tag, off, length


def _spki_raw_public_key(der: bytes) -> bytes:
    """Return the raw public key inside a DER SubjectPublicKeyInfo (the BIT STRING payload)."""
    tag, off, outer_len = _der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("SubjectPublicKeyInfo: outer SEQUENCE expected")
    outer_end = off + outer_len
    if outer_end != len(der):
        raise ValueError("SubjectPublicKeyInfo: trailing bytes after outer SEQUENCE")
    tag, alg_off, alg_len = _der_tlv(der, off)
    if tag != 0x30 or alg_off + alg_len > outer_end:
        raise ValueError("SubjectPublicKeyInfo: AlgorithmIdentifier expected")
    tag, bits_off, bits_len = _der_tlv(der, alg_off + alg_len)
    if tag != 0x03 or bits_len < 1 or bits_off + bits_len != outer_end or der[bits_off] != 0:
        raise ValueError("SubjectPublicKeyInfo: BIT STRING with no unused bits expected")
    return der[bits_off + 1:bits_off + bits_len]


def _openssl_interop(openssl_bin: str, c11_bin: str, go_bin: str) -> tuple[list[dict], bool]:
    """OpenSSL generates a key and signs; both engines must accept the signature and reject a 1-bit change.

    Keys are throwaway test keys that live only in a temporary directory.
    """
    rows: list[dict] = []
    all_ok = True
    msg = b"pq-verify OpenSSL interoperability check"
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        msg_path = tdp / "message.bin"
        msg_path.write_bytes(msg)
        for alg in OPENSSL_INTEROP_ALGS:
            key_path = tdp / f"{alg}.private"
            pub_path = tdp / f"{alg}.public.der"
            sig_path = tdp / f"{alg}.signature"
            subprocess.run([openssl_bin, "genpkey", "-algorithm", alg, "-out", str(key_path)],
                           check=True, capture_output=True)
            subprocess.run([openssl_bin, "pkey", "-in", str(key_path), "-pubout", "-outform", "DER", "-out", str(pub_path)],
                           check=True, capture_output=True)
            sign_cmd = [openssl_bin, "pkeyutl", "-sign", "-inkey", str(key_path), "-in", str(msg_path), "-out", str(sig_path)]
            # ML-DSA and SLH-DSA sign the message itself. Some OpenSSL builds want that stated with -rawin.
            if subprocess.run(sign_cmd + ["-rawin"], capture_output=True).returncode != 0:
                subprocess.run(sign_cmd, check=True, capture_output=True)
            pub_hex = _spki_raw_public_key(pub_path.read_bytes()).hex()
            sig = sig_path.read_bytes()
            tampered = bytes([sig[0] ^ 1]) + sig[1:]
            op = "DSA_VERIFY" if alg.startswith("ML-DSA") else "SLH_VERIFY"
            head = f"{op} {alg} pure none {pub_hex} {msg.hex()} -"
            vc, _ = _bench_batch(c11_bin, f"{head} {sig.hex()}", 1)
            vg, _ = _bench_batch(go_bin, f"{head} {sig.hex()}", 1)
            bc, _ = _bench_batch(c11_bin, f"{head} {tampered.hex()}", 1)
            bg, _ = _bench_batch(go_bin, f"{head} {tampered.hex()}", 1)
            ok = vc == "PASS" and vg == "PASS" and bc == "FAIL" and bg == "FAIL"
            if not ok:
                all_ok = False
            rows.append({
                "alg": alg,
                "openssl_signed_c11_verified": vc == "PASS",
                "openssl_signed_go_verified": vg == "PASS",
                "tampered_rejected_by_both": bc == "FAIL" and bg == "FAIL",
            })
    return rows, all_ok


def main() -> int:
    if len(sys.argv) < 4:
        print("Usage: run_sota_comparison.py <sota_compare_bin> <c11_bin> <go_bin>", file=sys.stderr)
        return 1
    sota_bin, c11_bin, go_bin = sys.argv[1], sys.argv[2], sys.argv[3]

    oqs_data = json.loads(subprocess.check_output([sota_bin], text=True))
    kem_rows = []
    all_ok = True

    for item in oqs_data["kems"]:
        alg = item["alg"]
        decap_cmd = f"KEM_DECAP {alg} {item['dk']} {item['ct']}"
        ek_cmd = f"KEM_EK_CHECK {alg} {item['ek']}"
        res_c, us_c = _bench_batch(c11_bin, decap_cmd, 500)
        res_g, us_g = _bench_batch(go_bin, decap_cmd, 500)
        ek_c, _ = _bench_batch(c11_bin, ek_cmd, 1)
        ek_g, _ = _bench_batch(go_bin, ek_cmd, 1)

        exp = f"OK {item['ss']}"
        ok = (item["liboqs_decap_ok"] and res_c == exp and res_g == exp and ek_c == "PASS" and ek_g == "PASS")
        if not ok:
            all_ok = False
        kem_rows.append({
            "alg": alg,
            "liboqs_0_16_0_decap_us": item["liboqs_decap_us"],
            "c11_decap_us": us_c,
            "go_decap_us": us_g,
            "shared_secret_3way_match": ok,
        })

    sig_rows = []
    for item in oqs_data["sigs"]:
        alg = item["alg"]
        iters = 500 if alg.startswith("ML-DSA") else 50
        v_cmd = f"DSA_VERIFY {alg} pure none {item['pk']} {item['msg']} - {item['sig']}" if alg.startswith("ML-DSA") else (
            f"SLH_VERIFY {alg} pure none {item['pk']} {item['msg']} - {item['sig']}"
        )
        bad_sig = f"{int(item['sig'][:2], 16) ^ 1:02x}" + item["sig"][2:]
        bad_cmd = v_cmd.rsplit(" ", 1)[0] + " " + bad_sig

        vc, us_c = _bench_batch(c11_bin, v_cmd, iters)
        vg, us_g = _bench_batch(go_bin, v_cmd, iters)
        bc, _ = _bench_batch(c11_bin, bad_cmd, 1)
        bg, _ = _bench_batch(go_bin, bad_cmd, 1)

        ok = (
            item["liboqs_verify_ok"]
            and item["liboqs_reject_tamper"]
            and vc == "PASS"
            and vg == "PASS"
            and bc == "FAIL"
            and bg == "FAIL"
        )
        if not ok:
            all_ok = False
        sig_rows.append({
            "alg": alg,
            "liboqs_0_16_0_verify_us": item["liboqs_verify_us"],
            "c11_verify_us": us_c,
            "go_verify_us": us_g,
            "valid_and_tamper_3way_match": ok,
        })

    # OpenSSL cross-check: OpenSSL signs, both engines verify. No helper outside this repository is needed.
    openssl_checks: list[dict] = []
    openssl_bin = _find_openssl()
    if openssl_bin is None:
        openssl_ver = "not found"
        openssl_status = "skipped: no openssl on PATH"
    else:
        openssl_ver = subprocess.check_output([openssl_bin, "version"], text=True).strip()
        if _openssl_supports_pqc(openssl_bin):
            openssl_checks, openssl_ok = _openssl_interop(openssl_bin, c11_bin, go_bin)
            openssl_status = "PASS" if openssl_ok else "FAIL"
            if not openssl_ok:
                all_ok = False
        else:
            openssl_status = "skipped: this openssl does not implement ML-DSA and SLH-DSA"

    out = {
        "liboqs_version": oqs_data["liboqs_version"],
        "openssl_version": openssl_ver,
        "kem_comparison": kem_rows,
        "signature_comparison": sig_rows,
        "openssl_interop_status": openssl_status,
        "openssl_interop": openssl_checks,
        "status": "PASS" if all_ok else "FAIL",
    }
    print(json.dumps(out, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
