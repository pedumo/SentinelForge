"""Execution manifest: complete per-run transparency.

For every stage records STARTED/COMPLETED/FAILED/SKIPPED/BLOCKED with command,
exit code, error, and downstream impact. Failures are never hidden to make a
report look successful.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ExecutionManifest:
    """Concurrency-safe execution manifest. All reads/writes guarded by a lock
    so worker threads never truncate or interleave each other's entries."""

    def __init__(self, run_dir: str):
        self.path = os.path.join(run_dir, "execution", "manifest.json")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._lock = threading.Lock()
        self.entries: list[dict] = []
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    self.entries = json.load(f)
            except (json.JSONDecodeError, OSError):
                self.entries = []

    def record(self, stage: str, status: str, target: str | None = None,
               command: str | None = None, exit_code: int | None = None,
               error: str | None = None, retried: bool | None = None,
               affected_downstream: bool | None = None) -> None:
        entry = {
            "ts": _now(), "stage": stage, "status": status,
            "target": target, "command": command, "exit_code": exit_code,
            "error": error, "retried": retried, "affected_downstream": affected_downstream,
        }
        with self._lock:
            self.entries.append(entry)
            self.flush_locked()

    def flush(self) -> None:
        with self._lock:
            self.flush_locked()

    def flush_locked(self) -> None:
        with open(self.path, "w") as f:
            json.dump(self.entries, f, indent=2)

    def counts(self) -> dict[str, int]:
        with self._lock:
            out = {}
            for e in self.entries:
                out[e["status"]] = out.get(e["status"], 0) + 1
            return out
