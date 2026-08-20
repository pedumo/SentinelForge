"""Controlled retry engine with exponential backoff.

Retries only *retryable* failures (timeout, transient network, exit codes marked
retryable). Permanent errors (missing binary, malformed args, permanent 4xx) are
never retried indefinitely. Records every attempt.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class RetryConfig:
    max_attempts: int = 3
    base_delay: float = 1.0
    max_delay: float = 60.0
    backoff_factor: float = 2.0
    retryable_exit_codes: set[int] = field(default_factory=lambda: {-1, 1})


# Exit codes / conditions that indicate a permanent (non-retryable) failure.
NON_RETRYABLE = {
    "binary not found", "timed out"  # (timeout is handled separately below)
}


def is_retryable(result) -> bool:
    """Classify a RunResult as retryable (True) or permanent (False)."""
    if getattr(result, "ok", False):
        return False  # success, nothing to retry
    if result.error is None and result.returncode == 0:
        return False
    # Missing binary is permanent (fixing PATH is a human action).
    if result.error and "binary not found" in result.error:
        return False
    # A timeout is transient -> retryable (unless max_attempts exceeded).
    if result.error and "timed out" in result.error:
        return True
    # Unknown exception (e.g. network) -> retryable.
    if result.error is not None:
        return True
    # Non-zero exit code: retry only if in the retryable set.
    return result.returncode in RetryConfig().retryable_exit_codes


def with_retry(func: Callable, retry: RetryConfig | None = None,
               on_attempt=None) -> tuple[object, list[dict]]:
    """Run `func()` with retries. Returns (final_result, attempt_log).

    func must return an object with `.ok`, `.returncode`, `.error`.
    attempt_log records each attempt for transparency.
    """
    retry = retry or RetryConfig()
    attempts_log: list[dict] = []
    last = None
    for attempt in range(1, retry.max_attempts + 1):
        last = func()
        attempts_log.append({"attempt": attempt, "ok": last.ok,
                             "returncode": last.returncode, "error": last.error})
        if on_attempt:
            on_attempt(attempt, last)
        if last.ok:
            break
        if attempt == retry.max_attempts:
            break
        if not is_retryable(last):
            break
        delay = min(retry.base_delay * (retry.backoff_factor ** (attempt - 1)),
                    retry.max_delay)
        time.sleep(delay)
    return last, attempts_log
