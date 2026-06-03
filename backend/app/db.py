"""
SQLite persistence layer for SOC-Explain investigations.
Uses Python's built-in sqlite3 — zero additional dependencies.

DB file: backend/data/investigations.db (auto-created, gitignored).
All DB operations are synchronous but run in a thread-pool executor
to avoid blocking FastAPI's async event loop.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).parent.parent / "data" / "investigations.db"

# One lock guards all synchronous writes so concurrent SSE streams don't collide
_write_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS investigations (
    id           TEXT PRIMARY KEY,
    scenario_id  TEXT,
    alert_json   TEXT NOT NULL,
    steps_json   TEXT,
    tier1_json   TEXT,
    tier2_json   TEXT,
    mitre_json   TEXT,
    status       TEXT NOT NULL DEFAULT 'investigating',
    model        TEXT,
    created_at   TEXT NOT NULL,
    completed_at TEXT,
    usage_json   TEXT
);
"""

# Migration: add usage_json column if upgrading from a pre-v1.1 schema
_MIGRATE_ADD_USAGE = """
ALTER TABLE investigations ADD COLUMN usage_json TEXT;
"""

_CREATE_INDEX = """
CREATE INDEX IF NOT EXISTS idx_investigations_scenario
    ON investigations (scenario_id);
"""


def init_db() -> None:
    """Create tables if they don't exist. Called once on app startup."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.execute(_CREATE_TABLE)
        conn.execute(_CREATE_INDEX)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(investigations)")}
        if "usage_json" not in cols:
            conn.execute(_MIGRATE_ADD_USAGE)
        conn.commit()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------

def create_investigation(
    inv_id: str,
    scenario_id: str | None,
    alert: dict,
    model: str,
) -> None:
    """Insert a new in-progress investigation row."""
    with _write_lock, _connect() as conn:
        conn.execute(
            """INSERT INTO investigations
               (id, scenario_id, alert_json, status, model, created_at)
               VALUES (?, ?, ?, 'investigating', ?, ?)""",
            (inv_id, scenario_id, json.dumps(alert), model, _now()),
        )
        conn.commit()


def update_investigation_complete(
    inv_id: str,
    steps: list[dict],
    tier1: dict | None,
    tier2: dict | None,
    mitre: dict | None,
    usage: dict | None = None,
) -> None:
    """Mark an investigation done and store all results."""
    with _write_lock, _connect() as conn:
        conn.execute(
            """UPDATE investigations SET
               steps_json   = ?,
               tier1_json   = ?,
               tier2_json   = ?,
               mitre_json   = ?,
               status       = 'done',
               completed_at = ?,
               usage_json   = ?
               WHERE id = ?""",
            (
                json.dumps(steps),
                json.dumps(tier1) if tier1 else None,
                json.dumps(tier2) if tier2 else None,
                json.dumps(mitre) if mitre else None,
                _now(),
                json.dumps(usage) if usage else None,
                inv_id,
            ),
        )
        conn.commit()


def update_investigation_status(inv_id: str, status: str) -> None:
    """Update status to 'stopped' or 'error'."""
    with _write_lock, _connect() as conn:
        conn.execute(
            "UPDATE investigations SET status = ?, completed_at = ? WHERE id = ?",
            (status, _now(), inv_id),
        )
        conn.commit()


def update_investigation_partial(
    inv_id: str,
    steps: list[dict],
    tier1: dict | None,
    tier2: dict | None,
    mitre: dict | None,
    status: str,
    usage: dict | None = None,
) -> None:
    """Save whatever results we have (used for stop/error mid-tier-generation)."""
    with _write_lock, _connect() as conn:
        conn.execute(
            """UPDATE investigations SET
               steps_json   = ?,
               tier1_json   = ?,
               tier2_json   = ?,
               mitre_json   = ?,
               status       = ?,
               completed_at = ?,
               usage_json   = ?
               WHERE id = ?""",
            (
                json.dumps(steps),
                json.dumps(tier1) if tier1 else None,
                json.dumps(tier2) if tier2 else None,
                json.dumps(mitre) if mitre else None,
                status,
                _now(),
                json.dumps(usage) if usage else None,
                inv_id,
            ),
        )
        conn.commit()


def get_investigation(inv_id: str) -> dict | None:
    """Return full investigation data, or None if not found."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE id = ?", (inv_id,)
        ).fetchone()
    return _row_to_full(row) if row else None


def get_investigation_by_scenario(scenario_id: str) -> dict | None:
    """Return the most recent completed investigation for a scenario."""
    with _connect() as conn:
        row = conn.execute(
            """SELECT * FROM investigations
               WHERE scenario_id = ? AND status = 'done'
               ORDER BY completed_at DESC LIMIT 1""",
            (scenario_id,),
        ).fetchone()
    return _row_to_full(row) if row else None


def list_investigations() -> list[dict]:
    """Return lightweight list of all investigations (no steps/tier body)."""
    with _connect() as conn:
        rows = conn.execute(
            """SELECT id, scenario_id, alert_json, status, model, created_at, completed_at
               FROM investigations ORDER BY created_at DESC"""
        ).fetchall()
    return [_row_to_summary(r) for r in rows]


def delete_investigation(inv_id: str) -> bool:
    """Delete an investigation. Returns True if a row was deleted."""
    with _write_lock, _connect() as conn:
        cur = conn.execute("DELETE FROM investigations WHERE id = ?", (inv_id,))
        conn.commit()
    return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Row converters
# ---------------------------------------------------------------------------

def _row_to_summary(row: sqlite3.Row) -> dict:
    alert = json.loads(row["alert_json"]) if row["alert_json"] else {}
    return {
        "id": row["id"],
        "scenario_id": row["scenario_id"],
        "alert": alert,
        "status": row["status"],
        "model": row["model"],
        "created_at": row["created_at"],
        "completed_at": row["completed_at"],
    }


def _row_to_full(row: sqlite3.Row) -> dict:
    d = _row_to_summary(row)
    d["steps"] = json.loads(row["steps_json"]) if row["steps_json"] else []
    d["tier1"] = json.loads(row["tier1_json"]) if row["tier1_json"] else None
    d["tier2"] = json.loads(row["tier2_json"]) if row["tier2_json"] else None
    d["mitre"] = json.loads(row["mitre_json"]) if row["mitre_json"] else None
    # usage_json is optional — only present on rows written by v1.1+
    try:
        d["usage"] = json.loads(row["usage_json"]) if row["usage_json"] else None
    except (IndexError, KeyError):
        d["usage"] = None
    return d
