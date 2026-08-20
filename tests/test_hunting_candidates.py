"""Candidate generation + pipeline registry + resume-state tests."""
from __future__ import annotations

import pytest

from core.stages import build_stages, PASSIVE_STAGES, ACTIVE_STAGES
from hunting.candidates import candidates_stage
from hunting.priority import score_candidate, classes_for_param

from tests.helpers import build_context


@pytest.fixture()
def ctx(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=True)
    yield c
    conn.close()


def _add_url(ctx, url, source="crawl"):
    return ctx.repo.upsert_url(ctx.program_id, url, source)


def test_stage_registry_includes_hunting_stages(ctx):
    pipeline = build_stages(ctx)
    for name in ("wellknown", "js", "api", "candidates", "verify"):
        assert name in pipeline.stages
        assert pipeline.stages[name] is not None


def test_stage_order_lists(ctx):
    assert "wellknown" in PASSIVE_STAGES
    assert "js" in PASSIVE_STAGES
    assert "api" in PASSIVE_STAGES
    assert "candidates" in PASSIVE_STAGES
    assert "verify" in ACTIVE_STAGES
    assert PASSIVE_STAGES.index("wellknown") > PASSIVE_STAGES.index("urls")
    assert ACTIVE_STAGES.index("verify") > ACTIVE_STAGES.index("scan")


def test_candidates_generated_from_params(ctx):
    url_id = _add_url(ctx, "https://example.com/search?id=1&next=/x")
    ctx.repo.add_parameter(url_id, "id", "1")
    ctx.repo.add_parameter(url_id, "next", "/x")
    out = candidates_stage(ctx)
    assert out.startswith("candidates_complete:")
    rows = ctx.repo.list_candidates(ctx.program_id)
    classes = {r["vuln_class"] for r in rows}
    assert "sqli" in classes or "xss" in classes
    assert len(rows) >= 1


def test_candidates_respect_engine_toggles(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=True)
    c.config.engines["sqli"] = {"enabled": False}
    url_id = c.repo.upsert_url(c.program_id, "https://example.com/search?id=1", "crawl")
    c.repo.add_parameter(url_id, "id", "1")
    candidates_stage(c)
    rows = c.repo.list_candidates(c.program_id)
    assert all(r["vuln_class"] != "sqli" for r in rows)
    conn.close()


def test_score_candidate_ranking(ctx):
    u = {"id": 1, "url": "https://example.com/api/v1/user"}
    high = score_candidate(ctx, u, "id", "sqli", tech_names=[], seen_hosts=1)
    low = score_candidate(ctx, u, "q", "xss", tech_names=[], seen_hosts=10)
    assert high[0] > low[0]


def test_classes_for_param_mapping():
    assert "sqli" in classes_for_param("id")
    assert "open_redirect" in classes_for_param("next")
    assert "ssrf" in classes_for_param("url")
    assert "lfi" in classes_for_param("file")


def test_hunt_state_resume(ctx):
    ctx.repo.set_hunt_state(ctx.program_id, "verify", "cand-1", "done")
    row = ctx.repo.get_hunt_state(ctx.program_id, "verify", "cand-1")
    assert row["status"] == "done"
    ctx.repo.set_hunt_state(ctx.program_id, "verify", "cand-1", "failed")
    row2 = ctx.repo.get_hunt_state(ctx.program_id, "verify", "cand-1")
    assert row2["status"] == "failed"


def test_learned_accumulates(ctx):
    ctx.repo.learn(ctx.program_id, "k", "fp", 0.6)
    ctx.repo.learn(ctx.program_id, "k", "fp", 0.6)
    row = ctx.repo.get_learned(ctx.program_id, "k")
    assert row["count"] == 2
    assert abs(row["score"] - 1.2) < 1e-9


def test_verify_stage_requires_active(tmp_path, tmp_config, monkeypatch):
    monkeypatch.delenv("HUNT_HERMETIC", raising=False)
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=False, authorize=False)
    from hunting.verify import verify_stage
    out = verify_stage(c)
    assert out == "verify_skipped:not_authorized"
    conn.close()