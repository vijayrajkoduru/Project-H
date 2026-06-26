"""
Red-team data store — per-engagement technique status + findings register.
Built on the same SQLite DB as the engagement/audit core.
"""
from __future__ import annotations

import db

STATUSES = ("not_started", "in_progress", "tested", "not_applicable")
SEVERITIES = ("info", "low", "medium", "high", "critical")


# --------------------------- technique status -----------------------------
def set_technique_status(engagement_id: int, technique_id: str, status: str, notes: str = "") -> None:
    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO technique_status (engagement_id, technique_id, status, notes, updated_at) "
            "VALUES (?,?,?,?,?) "
            "ON CONFLICT(engagement_id, technique_id) DO UPDATE SET "
            "status=excluded.status, notes=excluded.notes, updated_at=excluded.updated_at",
            (engagement_id, technique_id, status, notes, db.now_iso()),
        )
        conn.commit()
    finally:
        conn.close()


def get_technique_status(engagement_id: int) -> dict:
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT technique_id, status, notes FROM technique_status WHERE engagement_id=?",
            (engagement_id,),
        ).fetchall()
        return {r["technique_id"]: {"status": r["status"], "notes": r["notes"]} for r in rows}
    finally:
        conn.close()


def coverage(engagement_id: int) -> dict:
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT status, COUNT(*) c FROM technique_status WHERE engagement_id=? GROUP BY status",
            (engagement_id,),
        ).fetchall()
        return {r["status"]: r["c"] for r in rows}
    finally:
        conn.close()


# ------------------------------- findings ---------------------------------
def add_finding(*, engagement_id, title, severity, technique_id, asset, description, poc, remediation) -> dict:
    conn = db.connect()
    try:
        cur = conn.execute(
            "INSERT INTO findings (engagement_id, title, severity, technique_id, asset, "
            "description, poc, remediation, status, created_at) "
            "VALUES (?,?,?,?,?,?,?,?, 'open', ?)",
            (engagement_id, title, severity, technique_id, asset, description, poc, remediation, db.now_iso()),
        )
        conn.commit()
        return get_finding(cur.lastrowid)
    finally:
        conn.close()


def get_finding(finding_id: int) -> dict | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_findings(engagement_id: int) -> list[dict]:
    order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
    conn = db.connect()
    try:
        rows = conn.execute(
            f"SELECT * FROM findings WHERE engagement_id=? ORDER BY {order}, id DESC",
            (engagement_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_finding_status(finding_id: int, status: str) -> dict | None:
    conn = db.connect()
    try:
        conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
        conn.commit()
    finally:
        conn.close()
    return get_finding(finding_id)
