"""
Officer authentication — stdlib only (no bcrypt/passlib dependency).

PBKDF2-HMAC-SHA256 password hashing + server-side session tokens stored in
SQLite. On first run, seeds an admin account and prints a one-time password
so the operator can log in and create real officer accounts.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import db

_PBKDF2_ROUNDS = 200_000
_SESSION_HOURS = 8


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS
    )
    return dk.hex(), salt


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return secrets.compare_digest(candidate, expected_hash)


def seed_admin_if_empty() -> None:
    """Create a bootstrap admin on a fresh DB and print a one-time password."""
    conn = db.connect()
    try:
        n = conn.execute("SELECT COUNT(*) AS c FROM officers").fetchone()["c"]
        if n:
            return
        pw = secrets.token_urlsafe(12)
        h, salt = hash_password(pw)
        conn.execute(
            "INSERT INTO officers (username, full_name, badge_no, role, "
            "password_hash, password_salt, active, created_at) "
            "VALUES (?,?,?,?,?,?,1,?)",
            ("admin", "System Administrator", "ADMIN", "admin", h, salt, db.now_iso()),
        )
        conn.commit()
        bar = "=" * 64
        msg = (
            f"\n{bar}\n  BOOTSTRAP ADMIN CREATED\n"
            f"  username: admin\n"
            f"  password: {pw}\n"
            f"  Log in, create officer accounts, then DELETE this file.\n{bar}\n"
        )
        print(msg, flush=True)
        # Also persist once to a file — stdout is buffered when not a TTY and
        # the operator must be able to retrieve this credential reliably.
        cred_file = db.DATA_DIR / "BOOTSTRAP_ADMIN.txt"
        cred_file.write_text(msg, encoding="utf-8")
    finally:
        conn.close()


def create_officer(
    username: str, full_name: str, password: str,
    badge_no: str = "", role: str = "officer",
) -> dict:
    h, salt = hash_password(password)
    conn = db.connect()
    try:
        cur = conn.execute(
            "INSERT INTO officers (username, full_name, badge_no, role, "
            "password_hash, password_salt, active, created_at) VALUES (?,?,?,?,?,?,1,?)",
            (username, full_name, badge_no, role, h, salt, db.now_iso()),
        )
        conn.commit()
        return {"id": cur.lastrowid, "username": username, "role": role}
    finally:
        conn.close()


def login(username: str, password: str, ip: str | None = None) -> dict | None:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT * FROM officers WHERE username=? AND active=1", (username,)
        ).fetchone()
        if not row or not verify_password(password, row["password_salt"], row["password_hash"]):
            return None
        token = secrets.token_urlsafe(32)
        created = datetime.now(timezone.utc)
        expires = created + timedelta(hours=_SESSION_HOURS)
        conn.execute(
            "INSERT INTO sessions (token, officer_id, created_at, expires_at, ip) "
            "VALUES (?,?,?,?,?)",
            (token, row["id"], created.isoformat(), expires.isoformat(), ip),
        )
        conn.commit()
        return {
            "token": token,
            "officer": {
                "id": row["id"], "username": row["username"],
                "full_name": row["full_name"], "badge_no": row["badge_no"],
                "role": row["role"],
            },
        }
    finally:
        conn.close()


def officer_for_token(token: str | None) -> dict | None:
    if not token:
        return None
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT s.expires_at, o.* FROM sessions s "
            "JOIN officers o ON o.id = s.officer_id "
            "WHERE s.token=? AND o.active=1", (token,),
        ).fetchone()
        if not row:
            return None
        if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
            conn.execute("DELETE FROM sessions WHERE token=?", (token,))
            conn.commit()
            return None
        return {
            "id": row["id"], "username": row["username"],
            "full_name": row["full_name"], "badge_no": row["badge_no"],
            "role": row["role"],
        }
    finally:
        conn.close()


def logout(token: str | None) -> None:
    if not token:
        return
    conn = db.connect()
    try:
        conn.execute("DELETE FROM sessions WHERE token=?", (token,))
        conn.commit()
    finally:
        conn.close()
