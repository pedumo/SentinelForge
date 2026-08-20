"""Structured JSON logging with secret redaction.

Emits JSON lines to a file (and human text to stderr) so that every stage, tool
invocation, and error is auditable. Redaction removes anything that looks like a
secret before it ever hits disk.
"""
from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Patterns for values we must never persist. Conservative: redact anything keyed
# by these names or matching common token/cookie shapes.
_SECRET_KEYS = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|auth|cookie|session|"
    r"authorization|bearer|private[_-]?key|access[_-]?key|credential|jwt)"
)
# Fixed-width lookbehind alternatives only (Python 3.13 rejects variable width).
_SECRET_QUERY = (
    r"(?:(?<=[?&]token=)|(?<=[?&]key=)|(?<=[?&]pass=)|(?<=[?&]secret=)|"
    r"(?<=[?&]auth=)|(?<=[?&]api_key=)|(?<=[?&]apikey=)|(?<=[?&]password=)|"
    r"(?<=[?&]access_token=))[^&\s]+"
)
_SECRET_VALUE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+\-/]+=?|"
    r"(" + _SECRET_QUERY + r")|"
    r"[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,})"
)
_REDACTED = "[REDACTED]"


def redact(value: Any, depth: int = 0) -> Any:
    """Recursively scrub secret-like keys/values. Bounded depth for safety."""
    if depth > 8:
        return _REDACTED
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and _SECRET_KEYS.search(k):
                out[k] = _REDACTED
            else:
                out[k] = redact(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(v, depth + 1) for v in value]
    if isinstance(value, str):
        v = _SECRET_VALUE.sub(_REDACTED, value)
        return v
    return value


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class HuntLogger:
    def __init__(self, json_path: str | None = None, level: str = "INFO",
                 redact_secrets: bool = True):
        self.redact_secrets = redact_secrets
        self.level = getattr(logging, level.upper(), logging.INFO)
        self._console = logging.getLogger("hunt")
        self._console.setLevel(self.level)
        if not self._console.handlers:
            h = logging.StreamHandler(sys.stderr)
            h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
            self._console.addHandler(h)
        self._json_fh = None
        if json_path:
            p = Path(json_path).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            self._json_fh = open(p, "a")

    def _emit(self, level: str, event: str, **fields: Any):
        record = {"ts": _now(), "level": level, "event": event}
        record.update(fields)
        if self.redact_secrets:
            record = redact(record)
        self._console.log(getattr(logging, level, logging.INFO), event)
        if self._json_fh:
            self._json_fh.write(json.dumps(record, default=str) + "\n")
            self._json_fh.flush()

    def info(self, event: str, **kw): self._emit("INFO", event, **kw)
    def warn(self, event: str, **kw): self._emit("WARNING", event, **kw)
    def error(self, event: str, **kw): self._emit("ERROR", event, **kw)
    def debug(self, event: str, **kw): self._emit("DEBUG", event, **kw)

    def close(self):
        if self._json_fh:
            self._json_fh.close()
            self._json_fh = None
