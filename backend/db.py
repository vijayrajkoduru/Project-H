"""
SQLite persistence — single self-contained file DB for on-prem deployment.

No external database server (govt deployments are often air-gapped). Schema
covers officers, sessions, cases, and a hash-chained audit log.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = DATA_DIR / "phoneosint.db"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS officers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    full_name     TEXT NOT NULL,
    badge_no      TEXT,
    role          TEXT NOT NULL DEFAULT 'officer',   -- officer | supervisor | admin
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    officer_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip         TEXT,
    FOREIGN KEY(officer_id) REFERENCES officers(id)
);

CREATE TABLE IF NOT EXISTS cases (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number       TEXT UNIQUE NOT NULL,
    title             TEXT NOT NULL,
    fir_number        TEXT,
    authorization_ref TEXT,           -- warrant / court order reference
    authority         TEXT,           -- issuing authority
    status            TEXT NOT NULL DEFAULT 'open',   -- open | closed
    created_by        INTEGER NOT NULL,
    created_at        TEXT NOT NULL,
    closed_at         TEXT,
    FOREIGN KEY(created_by) REFERENCES officers(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    officer_id  INTEGER,
    officer_name TEXT,
    case_id     INTEGER,
    case_number TEXT,
    action      TEXT NOT NULL,        -- login | logout | case_create | case_close | lookup | lookup_denied
    target_type TEXT,
    target_value TEXT,
    detail      TEXT,                 -- canonical JSON (used in hash)
    ip          TEXT,
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_id);
CREATE INDEX IF NOT EXISTS idx_sessions_officer ON sessions(officer_id);

-- Red-team: per-engagement ATT&CK technique tracking
CREATE TABLE IF NOT EXISTS technique_status (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    technique_id  TEXT NOT NULL,         -- e.g. T1059
    status        TEXT NOT NULL DEFAULT 'not_started',  -- not_started|in_progress|tested|not_applicable
    notes         TEXT,
    updated_at    TEXT NOT NULL,
    UNIQUE(engagement_id, technique_id),
    FOREIGN KEY(engagement_id) REFERENCES cases(id)
);

-- Red-team: findings register
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    title         TEXT NOT NULL,
    severity      TEXT NOT NULL,         -- info|low|medium|high|critical
    technique_id  TEXT,                  -- mapped ATT&CK technique
    asset         TEXT,
    description   TEXT,
    poc           TEXT,                  -- proof-of-concept steps
    remediation   TEXT,
    status        TEXT NOT NULL DEFAULT 'open',  -- open|fixed|accepted
    created_at    TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES cases(id)
);

CREATE INDEX IF NOT EXISTS idx_tech_eng ON technique_status(engagement_id);
CREATE INDEX IF NOT EXISTS idx_find_eng ON findings(engagement_id);
"""


def init() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
