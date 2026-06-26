"""
Case management — every investigation is a case with an authorization
reference (warrant / court order). Searches are bound to an OPEN case, which
is what enforces lawful, accountable use.
"""
from __future__ import annotations

import db


def create(*, case_number, title, fir_number, authorization_ref, authority, created_by) -> dict:
    conn = db.connect()
    try:
        cur = conn.execute(
            "INSERT INTO cases (case_number, title, fir_number, authorization_ref, "
            "authority, status, created_by, created_at) VALUES (?,?,?,?,?, 'open', ?, ?)",
            (case_number, title, fir_number, authorization_ref, authority, created_by, db.now_iso()),
        )
        conn.commit()
        return get(cur.lastrowid)
    finally:
        conn.close()


def get(case_id: int) -> dict | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_all(status: str | None = None) -> list[dict]:
    conn = db.connect()
    try:
        if status:
            rows = conn.execute(
                "SELECT * FROM cases WHERE status=? ORDER BY id DESC", (status,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def close(case_id: int) -> dict | None:
    conn = db.connect()
    try:
        conn.execute(
            "UPDATE cases SET status='closed', closed_at=? WHERE id=?",
            (db.now_iso(), case_id),
        )
        conn.commit()
    finally:
        conn.close()
    return get(case_id)


def number_exists(case_number: str) -> bool:
    conn = db.connect()
    try:
        return conn.execute(
            "SELECT 1 FROM cases WHERE case_number=?", (case_number,)
        ).fetchone() is not None
    finally:
        conn.close()
