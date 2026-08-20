"""Vulnerability engine tests against the local fixture server (hermetic)."""
from __future__ import annotations

import pytest

from hunting.engines.sqli import SQLiEngine
from hunting.engines.cors import CORSEngine
from hunting.engines.misconfig import MisconfigEngine
from hunting.engines.lfi import LFIEngine
from hunting.engines.redirect import RedirectEngine
from hunting.engines.base import VERIFIED, NEEDS_REVIEW, FALSE_POSITIVE

from tests.fixtures.http_server import make_http_server, stop_http_server, base_url
from tests.helpers import build_context


@pytest.fixture()
def server():
    s, t = make_http_server()
    yield s
    stop_http_server(s)


@pytest.fixture()
def ctx(tmp_path, tmp_config, server):
    c, conn = build_context(tmp_path, tmp_config, program="127.0.0.1",
                            allow_active=True)
    c.repo.add_scope_rule(c.program_id, "ip", "127.0.0.1", excluded=False)
    c.config.rate["http_requests_per_second"] = 200
    c.config.client["timeout"] = 10
    yield c
    conn.close()


def _candidate(ctx, url: str, param: str, vuln_class: str) -> dict:
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    cid = ctx.repo.upsert_candidate(
        ctx.program_id, f"{parts.scheme}://{parts.netloc}", vuln_class, 0.9, 0.8,
        "test", endpoint=parts.path, parameter=param)
    return dict(ctx.repo.conn.execute(
        "SELECT * FROM candidates WHERE id=?", (cid,)).fetchone())


def test_sqli_error_based_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/error-sqli", "id", "sqli")
    eng = SQLiEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert verdict.severity == "high"
    assert verdict.evidence_id is not None
    assert "error-based" in " ".join(verdict.reasons)


def test_sqli_boolean_differential_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/sqlite-bool", "id", "sqli")
    eng = SQLiEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert "boolean" in " ".join(verdict.reasons).lower()


def test_sqli_time_based_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/sqlite-time", "id", "sqli")
    eng = SQLiEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert "time-based" in " ".join(verdict.reasons).lower()


def test_sqli_no_vuln_clean_endpoint(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/plain", "x", "sqli")
    eng = SQLiEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.outcome == FALSE_POSITIVE


def test_sqli_probes_recorded(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/error-sqli", "id", "sqli")
    eng = SQLiEngine(ctx)
    eng.run(cand)
    probes = ctx.repo.list_probes(cand["id"])
    assert len(probes) >= 2
    assert all(p["candidate_id"] == cand["id"] for p in probes)


def test_cors_credentialed_reflection_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/cors", "", "cors")
    eng = CORSEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert verdict.severity == "high"


def test_misconfig_git_config_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/ok", "", "misconfig")
    eng = MisconfigEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert any("git" in r.lower() for r in verdict.reasons)


def test_misconfig_debug_page_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/trace", "", "misconfig")
    eng = MisconfigEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert any("stack trace" in r.lower() for r in verdict.reasons)


def test_misconfig_clean_endpoint_false_positive(tmp_path, tmp_config):
    s2, t2 = make_http_server(serve_sensitive=False)
    try:
        c, conn = build_context(tmp_path, tmp_config, program="127.0.0.1",
                                allow_active=True)
        c.repo.add_scope_rule(c.program_id, "ip", "127.0.0.1", excluded=False)
        c.config.rate["http_requests_per_second"] = 200
        cand = _candidate(c, base_url(s2) + "/plain", "", "misconfig")
        eng = MisconfigEngine(c)
        verdict = eng.run(cand)
        assert verdict.outcome == FALSE_POSITIVE
        conn.close()
    finally:
        stop_http_server(s2)


def test_lfi_passwd_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/lfi-passwd", "file", "lfi")
    eng = LFIEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.verified
    assert "etc_passwd" in " ".join(verdict.reasons)


def test_lfi_clean_endpoint_false_positive(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/plain", "file", "lfi")
    eng = LFIEngine(ctx)
    verdict = eng.run(cand)
    assert verdict.outcome in (FALSE_POSITIVE, NEEDS_REVIEW)


def test_redirect_reflection_needs_review_without_canary(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/redirect-reflect", "url", "open_redirect")
    eng = RedirectEngine(ctx)
    eng.public_base = ""
    verdict = eng.run(cand)
    assert verdict.outcome == NEEDS_REVIEW
    assert any("Location" in r for r in verdict.reasons)


def test_redirect_to_operator_host_verified(ctx, server):
    base = base_url(server)
    cand = _candidate(ctx, base + "/redirect-reflect", "url", "open_redirect")
    eng = RedirectEngine(ctx)
    eng.public_base = "https://verify.invalid"
    verdict = eng.run(cand)
    assert verdict.verified


def test_engine_send_is_scope_denied_safe(ctx, server):
    from hunting.engines.base import BaseEngine
    base = base_url(server)
    cand = _candidate(ctx, base + "/ok", "x", "misconfig")
    eng = BaseEngine(ctx)
    resp = eng.send("GET", "http://192.0.2.1/x", candidate=cand, category="x")
    assert resp.error is not None
    assert "scope_denied" in resp.error