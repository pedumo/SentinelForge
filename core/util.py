"""Small filesystem helpers for stage I/O."""
from __future__ import annotations

import os
import tempfile


class Workspace:
    """Per-stage working directory, cleaned up on exit."""

    def __init__(self, base_dir: str, label: str):
        os.makedirs(base_dir, exist_ok=True)
        self.dir = tempfile.mkdtemp(prefix=f"{label}_", dir=base_dir)

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def write_lines(self, name: str, lines: list[str]) -> str:
        p = self.path(name)
        with open(p, "w") as f:
            f.write("\n".join(lines))
            if lines:
                f.write("\n")
        return p

    def read_lines(self, name: str) -> list[str]:
        p = self.path(name)
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [l.strip() for l in f if l.strip()]

    def cleanup(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)
