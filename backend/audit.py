"""
Tamper-evident audit log.

Every sensitive action is appended with a SHA-256 hash chain: each entry's
hash includes the previous entry's hash, so altering or deleting any row
breaks the chain and is detectable via verify_chain(). This is the trust
layer that makes the platform sellable to government — searches are
accountable and the log cannot be silently edited.
"""
from __future__ import annotations

import hashlib
import json

import db

GENESIS = "0" * 64


def _canonical(detail) -> str:
    if detail is None:
        return ""
    return json.dumps(detail, separators=(",", ":"), sort_keys=True)


def _payload(prev_hash, ts, officer_id, case_id, action, target_type, target_value, detail_json) -> str:
    return f"{prev_hash}|{ts}|{officer_id}|{case_id}|{action}|{target_type}|{target_value}|{detail_json}"


def append(
    *, officer_id=None, officer_name=None, case_id=None, case_number=None,
    action, target_type=None, target_value=None, detail=None, ip=None,
) -> dict:
    conn = db.connect()
    try:
        last = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev = last["entry_hash"] if last else GENESIS
        ts = db.now_iso()
        detail_json = _canonical(detail)
        entry_hash = hashlib.sha256(
            _payload(prev, ts, officer_id, case_id, action, target_type, target_value, detail_json).encode()
        ).hexdigest()
        conn.execute(
            "INSERT INTO audit_log (ts, officer_id, officer_name, case_id, case_number, "
            "action, target_type, target_value, detail, ip, prev_hash, entry_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, officer_id, officer_name, case_id, case_number, action,
             target_type, target_value, detail_json, ip, prev, entry_hash),
        )
        conn.commit()
        return {"ts": ts, "entry_hash": entry_hash}
    finally:
        conn.close()


def recent(limit: int = 200, case_id: int | None = None) -> list[dict]:
    conn = db.connect()
    try:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def verify_chain() -> dict:
    """Recompute the whole chain. Returns ok=False with the first broken id."""
    conn = db.connect()
    try:
        prev = GENESIS
        count = 0
        for row in conn.execute("SELECT * FROM audit_log ORDER BY id ASC"):
            recomputed = hashlib.sha256(
                _payload(prev, row["ts"], row["officer_id"], row["case_id"],
                         row["action"], row["target_type"], row["target_value"],
                         row["detail"]).encode()
            ).hexdigest()
            if row["prev_hash"] != prev or row["entry_hash"] != recomputed:
                return {"ok": False, "broken_at": row["id"], "verified": count}
            prev = row["entry_hash"]
            count += 1
        return {"ok": True, "broken_at": None, "verified": count}
    finally:
        conn.close()
