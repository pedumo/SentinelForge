"""Safe subprocess execution (arg arrays, no shell), with timing + summaries."""
from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Callable

from logs.logger import HuntLogger


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.error is None

    def stdout_summary(self, limit: int = 4000) -> str:
        return self.stdout[:limit]
    def stderr_summary(self, limit: int = 4000) -> str:
        return self.stderr[:limit]


class ToolRunner:
    def __init__(self, logger: HuntLogger | None = None, timeout: float = 600,
                 resolver: "Callable[[str], str | None] | None" = None):
        """resolver maps a tool name -> absolute binary path (for tools on a
        custom path_prefix or stub bindir). If None, argv[0] is used as-is."""
        self.logger = logger
        self.timeout = timeout
        self.resolver = resolver

    def _resolve(self, argv: list[str]) -> list[str]:
        if not argv:
            return argv
        if self.resolver:
            path = self.resolver(argv[0])
            if path:
                return [path, *argv[1:]]
        return argv

    def run(self, argv: list[str], timeout: float | None = None,
            input_text: str | None = None, cwd: str | None = None) -> RunResult:
        start = time.monotonic()
        argv = self._resolve(argv)
        t0 = time.time()
        try:
            r = subprocess.run(
                argv,
                capture_output=True, text=True, timeout=timeout or self.timeout,
                input=input_text, cwd=cwd,
                # No shell=True: argv is passed directly to execve.
            )
            dur = int((time.monotonic() - start) * 1000)
            res = RunResult(r.returncode, r.stdout or "", r.stderr or "", dur)
        except subprocess.TimeoutExpired as e:
            dur = int((time.monotonic() - start) * 1000)
            res = RunResult(
                -1, (e.stdout or "").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""),
                (e.stderr or "").decode() if isinstance(e.stderr, bytes) else (e.stderr or ""),
                dur, f"timed out after {timeout or self.timeout}s",
            )
        except FileNotFoundError:
            dur = int((time.monotonic() - start) * 1000)
            res = RunResult(-1, "", "", dur, f"binary not found: {argv[0]}")
        except Exception as e:  # noqa: BLE001
            dur = int((time.monotonic() - start) * 1000)
            res = RunResult(-1, "", "", dur, str(e))
        if self.logger:
            self.logger.debug(
                "subprocess", argv=" ".join(argv), rc=res.returncode,
                dur_ms=res.duration_ms, error=res.error,
            )
        _ = t0
        return res
