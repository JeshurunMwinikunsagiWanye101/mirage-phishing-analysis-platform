"""SQLite storage layer (parameterized queries only)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
  password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
  created_at TEXT NOT NULL, expires_at TEXT);
CREATE TABLE IF NOT EXISTS samples(
  id INTEGER PRIMARY KEY, label TEXT NOT NULL,
  from_address TEXT NOT NULL DEFAULT '', from_display TEXT NOT NULL DEFAULT '',
  reply_to TEXT NOT NULL DEFAULT '', spf TEXT NOT NULL DEFAULT 'none',
  dkim TEXT NOT NULL DEFAULT 'none', dmarc TEXT NOT NULL DEFAULT 'none',
  subject TEXT NOT NULL DEFAULT '', body_text TEXT NOT NULL DEFAULT '',
  links_json TEXT NOT NULL DEFAULT '[]', attachments_json TEXT NOT NULL DEFAULT '[]',
  risk_score INTEGER NOT NULL DEFAULT 0, verdict TEXT NOT NULL DEFAULT 'UNANALYSED',
  indicators_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY, sample_id INTEGER NOT NULL REFERENCES samples(id),
  author TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS user_reports(
  id INTEGER PRIMARY KEY, sample_id INTEGER REFERENCES samples(id),
  reporter TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'OPEN', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS awareness_items(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
"""


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def expiry_timestamp(ttl_seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()}
    if "expires_at" not in columns:  # migrate pre-remediation databases
        conn.execute("ALTER TABLE sessions ADD COLUMN expires_at TEXT")
    return conn


def audit(conn: sqlite3.Connection, actor: str, action: str, target: str = "", detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log(actor, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)",
        (actor, action, target, detail, utc_now()),
    )
    conn.commit()
