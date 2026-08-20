"""Retry engine tests: backoff, retryable classification, no infinite retries."""
import pytest

from core.retry import with_retry, RetryConfig, is_retryable


class _Res:
    def __init__(self, ok=False, returncode=1, error=None):
        self.ok = ok
        self.returncode = returncode
        self.error = error


def test_retries_transient_until_success():
    calls = {"n": 0}
    def run():
        calls["n"] += 1
        if calls["n"] < 3:
            return _Res(returncode=1, error="network hiccup")
        return _Res(ok=True)
    res, log = with_retry(run, RetryConfig(max_attempts=5, base_delay=0.01))
    assert res.ok
    assert len(log) == 3
    assert calls["n"] == 3


def test_no_retry_on_permanent_missing_binary():
    def run():
        return _Res(returncode=-1, error="binary not found")
    res, log = with_retry(run, RetryConfig(max_attempts=5, base_delay=0.01))
    assert len(log) == 1  # permanent, no retry


def test_stops_at_max_attempts():
    calls = {"n": 0}
    def run():
        calls["n"] += 1
        return _Res(returncode=1, error="timeout")
    res, log = with_retry(run, RetryConfig(max_attempts=3, base_delay=0.01))
    assert calls["n"] == 3
    assert len(log) == 3


def test_is_retryable_classification():
    assert is_retryable(_Res(returncode=-1, error="timed out after 30s")) is True
    assert is_retryable(_Res(returncode=-1, error="binary not found")) is False
    assert is_retryable(_Res(ok=True)) is False
