#!/usr/bin/env python3
"""stateful-sig-auditor: NIST SP 800-208 (LMS / HSS / XMSS / XMSS^MT) Stateful Signature Log Auditor.

Detects catastrophic one-time signature (OTS) state violations across JSONL, JSON, and CSV signing logs:
  1. LEAF_INDEX_REUSE: Same (key_id, tree_id) signs more than once with identical leaf index (q / idx_sig).
  2. STATE_ROLLBACK: Leaf index regresses below previously used or persisted index, or checkpoint next_index regresses, or state hash chain forks.
  3. SPLIT_BRAIN_FORK: Distinct HSM/signer nodes advance from same previous state hash or overlapping window without coordinated reservation.
  4. TREE_EXHAUSTION_OVERFLOW: Leaf index negative or >= 2^h for declared SP 800-208 parameter set height h.

SP 800-208 compliant forward skips (crash-safe batch reservation where index advances monotonically within [0, 2^h)) and VERIFY-only events do NOT trigger false positives.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import re
import sys

PARAM_HEIGHT_PATTERNS: list[tuple[re.Pattern[str], int]] = [
    (re.compile(r"_H(\d+)(?:_|\b)", re.I), 0),                # LMS_SHA256_M32_H5 or LMS_SHA256_M32_H5_LMOTS_...
    (re.compile(r"XMSSMT-[A-Z0-9_]+_(\d+)[/_]\d+_", re.I), 0),  # XMSSMT-SHA2_20/2_256 or XMSSMT-SHA2_20_2_256 -> total h=20
    (re.compile(r"XMSS-[A-Z0-9_]+_(\d+)_", re.I), 0),         # XMSS-SHA2_10_256 -> h=10
]


def infer_tree_height(rec: dict) -> int | None:
    for k in ("tree_height", "height", "h"):
        if k in rec and rec[k] is not None and str(rec[k]).strip() != "":
            try:
                return int(rec[k])
            except ValueError:
                pass
    alg = str(rec.get("algorithm") or rec.get("scheme") or rec.get("param_set") or "")
    for pat, _ in PARAM_HEIGHT_PATTERNS:
        m = pat.search(alg)
        if m:
            return int(m.group(1))
    return None


def _pick_str(rec: dict, keys: tuple[str, ...], default: str = "") -> str:
    for k in keys:
        v = rec.get(k)
        if v is not None and str(v).strip() != "":
            return str(v).strip()
    return default


def _pick_int(rec: dict, keys: tuple[str, ...]) -> int | None:
    for k in keys:
        if k in rec and rec[k] is not None and not isinstance(rec[k], bool) and str(rec[k]).strip() != "":
            try:
                return int(rec[k])
            except ValueError:
                return None
    return None


def load_records(path: Path) -> list[dict]:
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if path.suffix.lower() == ".csv":
        return list(csv.DictReader(raw.splitlines()))
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("Expected JSON array")
        return data
    out = []
    for ln in raw.splitlines():
        s = ln.strip()
        if s:
            out.append(json.loads(s))
    return out


def audit_log_records(records: list[dict]) -> dict:
    findings: list[dict] = []
    # State tracked per independent tree stream: (key_id, hss_level, tree_id)
    streams: dict[tuple[str, str, str], dict] = {}

    for row_idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            findings.append({"row": row_idx, "type": "MALFORMED_RECORD", "detail": "Record is not an object"})
            continue

        op = _pick_str(rec, ("op", "operation", "event", "event_type", "action", "type"), "SIGN").upper()
        key_id = _pick_str(rec, ("key_id", "key", "pubkey_id", "key_label", "signer_key"), "default_key")
        raw_level = _pick_str(rec, ("hss_level", "level", "layer"), "0")
        level = str(int(raw_level)) if raw_level.isdigit() else raw_level
        tree_id = _pick_str(rec, ("tree_id", "I", "subtree_id", "tree_uid"), "root_tree")
        node_id = _pick_str(rec, ("node_id", "hsm_id", "host", "instance"), "primary")

        stream_key = (key_id, level, tree_id)
        st = streams.setdefault(stream_key, {
            "used_indices": {},          # q -> first_row
            "max_signed_q": -1,
            "persisted_next_q": -1,      # monotonic non-volatile ceiling/checkpoint
            "last_state_hash": None,
            "seen_prev_hashes": {},      # prev_state_hash -> (row, node_id, state_hash)
            "active_node": None,
            "tree_height": None,
        })

        h = infer_tree_height(rec)
        if h is not None:
            st["tree_height"] = h

        prev_sh = _pick_str(rec, ("prev_state_hash", "parent_state_hash"), "")
        curr_sh = _pick_str(rec, ("state_hash", "new_state_hash"), "")

        # Verify state-hash chain continuity / fork if state hashes are logged
        if prev_sh:
            if prev_sh in st["seen_prev_hashes"]:
                prev_row, prev_node, prev_curr = st["seen_prev_hashes"][prev_sh]
                if op not in ("VERIFY", "AUDIT", "INSPECT"):
                    findings.append({
                        "row": row_idx,
                        "type": "SPLIT_BRAIN_FORK" if prev_node != node_id else "STATE_ROLLBACK",
                        "stream": list(stream_key),
                        "detail": f"prev_state_hash {prev_sh} already consumed at row {prev_row} (node={prev_node} vs {node_id})",
                    })
            elif st["last_state_hash"] is not None and prev_sh != st["last_state_hash"] and op not in ("VERIFY", "AUDIT", "INSPECT"):
                findings.append({
                    "row": row_idx,
                    "type": "STATE_ROLLBACK",
                    "stream": list(stream_key),
                    "detail": f"State hash discontinuity: expected prev={st['last_state_hash']}, got {prev_sh}",
                })
            if op not in ("VERIFY", "AUDIT", "INSPECT"):
                st["seen_prev_hashes"][prev_sh] = (row_idx, node_id, curr_sh)
        if curr_sh and op not in ("VERIFY", "AUDIT", "INSPECT"):
            st["last_state_hash"] = curr_sh

        # Read-only signature verifications & operational heartbeat/metadata logs without OTS consumption
        if op in ("VERIFY", "SIGVER", "AUDIT", "INSPECT", "HEALTHCHECK", "HEARTBEAT", "BACKUP", "STATUS", "PING"):
            continue

        # Handle explicit state checkpoint / restore / reservation events
        next_q = _pick_int(rec, ("next_q", "next_index", "persisted_next_q", "persisted_index", "state_counter", "reserved_until"))
        if op in ("CHECKPOINT", "PERSIST", "RESERVE", "STATE_SAVE", "RESTORE", "STATE_RESTORE", "INIT", "KEYGEN"):
            if op in ("RESTORE", "STATE_RESTORE") and next_q is not None:
                if next_q <= st["max_signed_q"] or (st["persisted_next_q"] >= 0 and next_q < st["persisted_next_q"]):
                    findings.append({
                        "row": row_idx,
                        "type": "STATE_ROLLBACK",
                        "stream": list(stream_key),
                        "detail": f"Restored next_q={next_q} regresses below max_signed_q={st['max_signed_q']} / persisted_next_q={st['persisted_next_q']}",
                    })
                st["persisted_next_q"] = next_q
            elif op in ("INIT", "KEYGEN"):
                if st["max_signed_q"] >= 0 or st["persisted_next_q"] > 0:
                    # Re-initializing the exact same (key_id, level, tree_id) resets state!
                    findings.append({
                        "row": row_idx,
                        "type": "STATE_ROLLBACK",
                        "stream": list(stream_key),
                        "detail": f"Re-initialization of active stateful tree {stream_key} after max_signed_q={st['max_signed_q']}",
                    })
                st["persisted_next_q"] = next_q if next_q is not None else 0
            elif next_q is not None:
                if st["persisted_next_q"] >= 0 and next_q < st["persisted_next_q"]:
                    findings.append({
                        "row": row_idx,
                        "type": "STATE_ROLLBACK",
                        "stream": list(stream_key),
                        "detail": f"Persisted next_q regressed from {st['persisted_next_q']} to {next_q}",
                    })
                if next_q <= st["max_signed_q"]:
                    findings.append({
                        "row": row_idx,
                        "type": "STATE_ROLLBACK",
                        "stream": list(stream_key),
                        "detail": f"Persisted next_q={next_q} <= already signed q={st['max_signed_q']}",
                    })
                st["persisted_next_q"] = max(st["persisted_next_q"], next_q) if op != "RESTORE" else next_q
            continue

        # Signing event (SIGN / SIGGEN / ISSUE / ATTEST / ROTATE_SIGN)
        q = _pick_int(rec, ("q", "leaf_index", "idx_sig", "ots_index", "index", "leaf"))
        if q is None:
            findings.append({"row": row_idx, "type": "MISSING_LEAF_INDEX", "stream": list(stream_key), "detail": f"Signing op {op} missing leaf index"})
            continue

        # Check tree bounds if height known
        eff_h = st["tree_height"]
        if q < 0 or (eff_h is not None and q >= (1 << eff_h)):
            findings.append({
                "row": row_idx,
                "type": "TREE_EXHAUSTION_OVERFLOW",
                "stream": list(stream_key),
                "leaf_index": q,
                "detail": f"Leaf index q={q} outside valid tree bounds [0, {1 << eff_h if eff_h is not None else '?'})",
            })

        # 1. Exact leaf index reuse check
        if q in st["used_indices"]:
            first_row = st["used_indices"][q]
            findings.append({
                "row": row_idx,
                "type": "LEAF_INDEX_REUSE",
                "stream": list(stream_key),
                "leaf_index": q,
                "first_used_row": first_row,
                "detail": f"Catastrophic OTS leaf index reuse: q={q} already used at row {first_row}",
            })

        # 2. Monotonicity / rollback check (signing with q < max_signed_q means state regressed / out-of-order replay)
        elif q < st["max_signed_q"]:
            findings.append({
                "row": row_idx,
                "type": "STATE_ROLLBACK",
                "stream": list(stream_key),
                "leaf_index": q,
                "detail": f"Leaf index regressed: q={q} < previously signed max_q={st['max_signed_q']}",
            })

        # Also check inline next_q if carried on the SIGN record itself
        if next_q is not None:
            if next_q <= q:
                findings.append({
                    "row": row_idx,
                    "type": "STATE_ROLLBACK",
                    "stream": list(stream_key),
                    "leaf_index": q,
                    "detail": f"Post-sign next_q={next_q} did not advance past signed q={q}",
                })
            elif st["persisted_next_q"] >= 0 and next_q < st["persisted_next_q"]:
                findings.append({
                    "row": row_idx,
                    "type": "STATE_ROLLBACK",
                    "stream": list(stream_key),
                    "leaf_index": q,
                    "detail": f"Post-sign next_q={next_q} regressed below prior persisted_next_q={st['persisted_next_q']}",
                })
            st["persisted_next_q"] = next_q

        st["used_indices"].setdefault(q, row_idx)
        if q > st["max_signed_q"]:
            st["max_signed_q"] = q

    violation_types = sorted({f["type"] for f in findings})
    return {
        "status": "VIOLATION_DETECTED" if findings else "CLEAN",
        "records_scanned": len(records),
        "streams_tracked": len(streams),
        "violation_count": len(findings),
        "violation_types": violation_types,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit LMS/HSS/XMSS/XMSS^MT stateful signature logs (NIST SP 800-208).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_one = sub.add_parser("audit", help="Audit a single JSONL/JSON/CSV stateful signature log")
    p_one.add_argument("--log", required=True)
    p_one.add_argument("--out", default="")

    p_dir = sub.add_parser("audit-batch", help="Audit a directory of log files and emit summary JSON")
    p_dir.add_argument("--dir", required=True)
    p_dir.add_argument("--out", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "audit":
        try:
            res = audit_log_records(load_records(Path(args.log)))
        except Exception as exc:
            res = {
                "status": "VIOLATION_DETECTED",
                "records_scanned": 0,
                "streams_tracked": 0,
                "violation_count": 1,
                "violation_types": ["MALFORMED_LOG_FILE"],
                "findings": [{"row": 0, "type": "MALFORMED_LOG_FILE", "detail": str(exc)}],
            }
        res["file"] = str(args.log)
        txt = json.dumps(res, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(txt + "\n", encoding="utf-8")
        print(txt)
        return 1 if res["violation_count"] > 0 else 0

    dpath = Path(args.dir)
    files = sorted([p for p in dpath.iterdir() if p.is_file() and p.suffix.lower() in (".jsonl", ".json", ".csv")])
    per_file = []
    flagged = 0
    for f in files:
        try:
            r = audit_log_records(load_records(f))
        except Exception as exc:
            r = {
                "status": "VIOLATION_DETECTED",
                "records_scanned": 0,
                "streams_tracked": 0,
                "violation_count": 1,
                "violation_types": ["MALFORMED_LOG_FILE"],
                "findings": [{"row": 0, "type": "MALFORMED_LOG_FILE", "detail": str(exc)}],
            }
        r["file"] = f.name
        if r["violation_count"] > 0:
            flagged += 1
        per_file.append(r)

    summary = {
        "files_scanned": len(files),
        "files_flagged": flagged,
        "files_clean": len(files) - flagged,
        "results": per_file,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
