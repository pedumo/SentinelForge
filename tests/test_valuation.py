"""Target valuation engine (v2 Layer 1) tests."""
import json

import pytest

from valuation.payout_model import (decay_multiplier, expected_payout,
                                    parse_payout_json, payout_tiers_for)
from valuation.program_scorer import score_program
from valuation.portfolio import rank_programs
from valuation.asset_scorer import score_assets


# ---------- payout model ----------

def test_payout_tiers_preset():
    tiers = payout_tiers_for("premium")
    assert tiers["critical"] == 5000.0
    assert payout_tiers_for("bogus") == payout_tiers_for("standard")


def test_parse_payout_json_valid_and_garbage():
    assert parse_payout_json('{"critical": 10000, "high": 2500}') == {
        "critical": 10000.0, "high": 2500.0}
    assert parse_payout_json("") == {}
    assert parse_payout_json("not json") == {}
    assert parse_payout_json('[1,2]') == {}
    assert parse_payout_json('{"critical": "high"}') == {}


def test_expected_payout_weighted():
    tiers = {"critical": 1000.0, "high": 0.0, "medium": 0.0, "low": 0.0}
    assert expected_payout(tiers) == pytest.approx(50.0)  # 0.05 * 1000
    tiers2 = {"critical": 0.0, "high": 1000.0, "medium": 0.0, "low": 0.0}
    assert expected_payout(tiers2) == pytest.approx(200.0)  # 0.20 * 1000


def test_decay_multiplier():
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    fresh = (now - timedelta(days=2)).isoformat()
    stale = (now - timedelta(weeks=32)).isoformat()
    assert decay_multiplier(fresh, decay_weeks=16) == 1.0
    assert decay_multiplier(stale, decay_weeks=16) == 0.5
    assert decay_multiplier(stale, decay_weeks=16, now=now.isoformat()) == 0.5
    mid = decay_multiplier((now - timedelta(weeks=8)).isoformat(),
                           decay_weeks=16, now=now.isoformat())
    assert 0.77 < mid < 0.79
    assert decay_multiplier(None) == 0.5


# ---------- program scoring ----------

def _seed_program(tmp_db, name="example.com", **meta_kwargs):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program(name)
    if meta_kwargs:
        repo.upsert_program_meta(pid, **meta_kwargs)
    return pid


def _valuation_cfg(**overrides):
    from config.settings import DEFAULT_CONFIG
    cfg = dict(DEFAULT_CONFIG["valuation"])
    cfg.update(overrides)
    return cfg


def test_score_program_minimal(tmp_db):
    repo = tmp_db["repo"]
    pid = _seed_program(tmp_db)
    score = score_program(repo, _valuation_cfg(), pid)
    assert score.program_name == "example.com"
    assert score.ev_per_hour > 0
    assert 0 < score.finding_rate <= 0.17
    assert score.acceptance_rate == 0.45
    assert score.expected_payout == pytest.approx(
        expected_payout(payout_tiers_for("standard")))
    assert score.confidence >= 0.1
    assert any("surface_richness" in line for line in score.explanation)
    # never writes
    assert repo.latest_program_score(pid) is None


def test_score_program_custom_payout_and_history(tmp_db):
    repo = tmp_db["repo"]
    pid = _seed_program(tmp_db, payout_json=json.dumps(
        {"critical": 10000, "high": 5000, "medium": 1000, "low": 200}),
        disclosure="private", submitted_count=10, accepted_count=7)
    score = score_program(repo, _valuation_cfg(), pid)
    assert score.acceptance_rate == 0.7
    assert score.expected_payout == pytest.approx(
        expected_payout(parse_payout_json('{"critical": 10000, "high": 5000, '
                                          '"medium": 1000, "low": 200}')))
    assert score.confidence > 0.6
    assert any("tier=custom" in line for line in score.explanation)


def test_score_program_rich_surface_ranks_higher(tmp_db):
    repo = tmp_db["repo"]
    thin = _seed_program(tmp_db, "thin.com")
    rich = _seed_program(tmp_db, "rich.com")
    for i in range(120):
        repo.upsert_asset(rich, f"a{i}.rich.com", "subdomain", "test")
    for i in range(30):
        repo.upsert_url(rich, f"https://a{i}.rich.com/x", "test")
    for i in range(20):
        repo.upsert_endpoint_operation(
            rich, origin=f"https://api{i}.rich.com", method="GET",
            path_template=f"/v1/res/{i}", sensitivity="financial")
    s_thin = score_program(repo, _valuation_cfg(), thin)
    s_rich = score_program(repo, _valuation_cfg(), rich)
    assert s_rich.finding_rate > s_thin.finding_rate
    assert s_rich.ev_per_hour > s_thin.ev_per_hour


def test_score_program_unknown_program_raises(tmp_db):
    with pytest.raises(ValueError):
        score_program(tmp_db["repo"], _valuation_cfg(), 9999)


def test_rank_programs_order_and_persist(tmp_db):
    repo = tmp_db["repo"]
    _seed_program(tmp_db, "low.com")
    _seed_program(tmp_db, "high.com",
                  payout_json=json.dumps(
                      {"critical": 20000, "high": 8000, "medium": 2000, "low": 500}),
                  submitted_count=8, accepted_count=6)
    scores = rank_programs(repo, _valuation_cfg(), persist=True)
    assert [s.program_name for s in scores] == ["high.com", "low.com"]
    assert repo.latest_program_score(scores[0].program_id) is not None
    # snapshots accumulate (versioned history)
    rank_programs(repo, _valuation_cfg(), persist=True)
    rows = repo.conn.execute(
        "SELECT COUNT(*) FROM program_scores").fetchone()
    assert rows[0] == 4


# ---------- asset scoring ----------

def test_score_assets_ranks_sensitive_assets_first(tmp_db):
    repo = tmp_db["repo"]
    pid = _seed_program(tmp_db)
    public = repo.upsert_asset(pid, "www.example.com", "subdomain", "test")
    sensitive = repo.upsert_asset(pid, "api.example.com", "subdomain", "test")
    repo.upsert_url(pid, "https://www.example.com/", "test", asset_id=public)
    repo.upsert_endpoint_operation(
        pid, origin="https://api.example.com", method="POST",
        path_template="/v1/payments", sensitivity="financial",
        asset_id=sensitive)
    scores = score_assets(repo, pid, valuation_cfg=_valuation_cfg())
    assert scores[0].asset_id == sensitive
    assert scores[0].impact == 0.95
    assert any("sensitivity=financial" in line for line in scores[0].reason)
    assert all(s.ev <= 1.0 for s in scores)


def test_score_assets_cloud_attention_flag(tmp_db):
    repo = tmp_db["repo"]
    pid = _seed_program(tmp_db)
    aid = repo.upsert_asset(pid, "cdn.example.com", "subdomain", "test")
    repo.upsert_intelligence_node(
        pid, "cloud", f"cloud:amazonaws.com:{aid}", "cdn.example.com.s3.amazonaws.com",
        asset_id=aid, data={"provider_indicator": "amazonaws.com"},
        confidence=0.65, source="passive_correlation")
    scores = score_assets(repo, pid, valuation_cfg=_valuation_cfg())
    cdn = next(s for s in scores if s.asset_id == aid)
    assert cdn.attention is True