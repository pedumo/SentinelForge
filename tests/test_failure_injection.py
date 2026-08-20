"""Failure injection tests (spec §31).

Intentionally exercise: missing binary, bad config, invalid target, timeout,
tool exit code 1, empty output, malformed JSON, AI failure, interrupted
execution. The system must fail gracefully and accurately — never converting a
failure into success.
"""
import os

import pytest

from tools.runner import ToolRunner
from logs.logger import HuntLogger


class _NoopLogger:
    def debug(self, *a, **k): pass


def test_missing_binary_runner():
    r = ToolRunner(_NoopLogger(), timeout=10)
    res = r.run(["/nonexistent/binary-xyz", "-flag"])
    assert not res.ok
    assert "not found" in (res.error or "")


def test_tool_exit_code_1_not_success():
    r = ToolRunner(_NoopLogger(), timeout=10)
    res = r.run(["python3", "-c", "import sys; sys.exit(1)"])
    assert res.returncode == 1
    assert not res.ok


def test_tool_timeout():
    r = ToolRunner(_NoopLogger(), timeout=1)
    res = r.run(["python3", "-c", "import time; time.sleep(5)"])
    assert res.error and "timed out" in res.error
    assert not res.ok


def test_empty_output_is_not_failure_and_not_success_claim(tmp_path, tmp_config):
    """Empty scanner output must yield zero findings, not a fabricated result."""
    from tests.helpers import build_context
    from scanning.nuclei import _ingest
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    findings, evidences = _ingest(ctx, "", 1)
    assert findings == 0 and evidences == 0
    conn.close()


def test_malformed_json_ignored_not_crash(tmp_path, tmp_config):
    from scanning.nuclei import _ingest
    from tests.helpers import build_context
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    findings, evidences = _ingest(ctx, "not json at all\njust text\n", 1)
    assert findings == 0 and evidences == 0
    conn.close()


def test_bad_config_rejected(tmp_path):
    from config.settings import load_config, DEFAULT_CONFIG
    import yaml
    from copy import deepcopy
    bad = deepcopy(DEFAULT_CONFIG)
    bad["rate"]["http_requests_per_second"] = "fast"
    p = tmp_path / "bad.yaml"
    p.write_text(yaml.safe_dump(bad))
    with pytest.raises(ValueError):
        load_config(p)


def test_invalid_target_rejected(tmp_path):
    from scope.loader import _classify_entry
    _, _, ok = _classify_entry("!!bad!!")
    assert not ok


def test_ai_malformed_json_falls_back():
    from ai.triage import _parse_llm_response
    assert _parse_llm_response({"unexpected": "shape"}) is None
    assert _parse_llm_response("not json") is None


def test_ai_failure_continues_without_ai():
    from ai.triage import heuristic_triage, llm_triage
    # llm_triage with no config returns None -> system continues heuristically
    class _Cfg:
        def __init__(self):
            self.raw = {"ai": {"llm_endpoint": "", "api_key": ""}}
    class _Ctx:
        def __init__(self):
            self.config = _Cfg()
    assert llm_triage(_Ctx(), {}) is None


def test_interrupted_execution_manifest_records_failure(tmp_path):
    from core.manifest import ExecutionManifest
    m = ExecutionManifest(str(tmp_path))
    m.record("scan", "FAILED", target="x.com", error="KeyboardInterrupt")
    counts = m.counts()
    assert counts["FAILED"] == 1
