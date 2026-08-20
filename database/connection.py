"""SQLite connection management with WAL, FK enforcement, and safe concurrency."""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path

_lock = threading.RLock()


def connect(db_path: str | os.PathLike) -> sqlite3.Connection:
    """Open a connection to the hunt database with sensible PRAGMAs.

    WAL allows a writer plus concurrent readers; busy_timeout makes concurrent
    access safe instead of raising immediately.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False permits a pooled/worker model. Safety comes from
    # WAL mode + busy_timeout + short, immediately-committed transactions; we
    # never hold long-lived writes across threads on one connection.
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def transact(conn: sqlite3.Connection):
    """Context manager that commits on success, rolls back on error."""
    class _Ctx:
        def __init__(self, c):
            self.c = c
        def __enter__(self):
            return self.c
        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                self.c.commit()
            else:
                self.c.rollback()
            return False
    return _Ctx(conn)


def wait_for_lock(conn: sqlite3.Connection, timeout: float = 30.0):
    """Best-effort helper; sqlite3 busy_timeout already handles contention."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            conn.execute("BEGIN IMMEDIATE")
            return True
        except sqlite3.OperationalError:
            time.sleep(0.05)
    return False
