"""Schema management: load schema.sql and track the applied version."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 5
_SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def apply_schema(conn: sqlite3.Connection) -> int:
    """Apply the SQL schema idempotently (CREATE IF NOT EXISTS) and record version."""
    sql = _SCHEMA_PATH.read_text()
    conn.executescript(sql)
    conn.execute(
        "INSERT OR IGNORE INTO migrations(version) VALUES (?)", (SCHEMA_VERSION,)
    )
    conn.commit()
    return SCHEMA_VERSION


def current_version(conn: sqlite3.Connection) -> int | None:
    try:
        row = conn.execute(
            "SELECT MAX(version) AS v FROM migrations"
        ).fetchone()
        return row["v"] if row and row["v"] is not None else None
    except sqlite3.OperationalError:
        return None
