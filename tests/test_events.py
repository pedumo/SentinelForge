"""Append-only audit event bus tests."""
import pytest


def test_event_append_and_seq(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    e1 = repo.append_event("stage_start", actor="pipeline", ref_type="stage",
                           ref_id=None, program_id=pid, data={"stage": "recon"})
    e2 = repo.append_event("payout_updated", actor="operator", ref_type="program",
                           ref_id=pid, program_id=pid)
    assert e1 != e2
    rows = repo.list_events(limit=10)
    assert [r["seq"] for r in rows] == [2, 1]
    assert rows[0]["kind"] == "payout_updated"


def test_event_filters(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("a.com")
    pid2 = repo.get_or_create_program("b.com")
    repo.append_event("stage_start", program_id=pid)
    repo.append_event("stage_done", program_id=pid)
    repo.append_event("payout_updated", program_id=pid2)
    assert len(repo.list_events(kind="stage_start")) == 1
    assert len(repo.list_events(program_id=pid)) == 2
    assert len(repo.list_events(program_id=pid2)) == 1
    assert len(repo.list_events(kind="stage", program_id=pid)) == 0


def test_event_limit_and_order(tmp_db):
    repo = tmp_db["repo"]
    for i in range(5):
        repo.append_event(f"kind_{i}")
    rows = repo.list_events(limit=2)
    assert [r["kind"] for r in rows] == ["kind_4", "kind_3"]


def test_event_data_roundtrip(tmp_db):
    repo = tmp_db["repo"]
    repo.append_event("scored", data={"ev": 0.042, "ok": True, "note": None})
    row = repo.list_events(limit=1)[0]
    import json
    data = json.loads(row["data_json"])
    assert data == {"ev": 0.042, "ok": True, "note": None}


def test_append_only_no_write_path(tmp_db):
    repo = tmp_db["repo"]
    with pytest.raises(AttributeError):
        repo.delete_event(1)  # no such API by design
    with pytest.raises(AttributeError):
        repo.update_event(1, kind="x")


def test_pipeline_emits_stage_events(tmp_db, tmp_config):
    """Stage orchestration appends stage_start/stage_done events."""
    from core.context import Context
    from core.pipeline import run_stage
    from logs.logger import HuntLogger

    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    logger = HuntLogger(json_path=str(tmp_path := tmp_db["path"]) + ".log",
                        level="INFO", redact_secrets=True)
    ctx = Context(config=tmp_config, logger=logger, repo=repo, tools={},
                  program_id=pid, program_name="example.com")

    def fake_stage(c):
        return "fake_done"

    result = run_stage(ctx, "recon", fake_stage)
    assert result == "fake_done"
    kinds = [e["kind"] for e in repo.list_events(limit=10)]
    assert kinds[:2] == ["stage_done", "stage_start"]
    logger.close()

    # resuming: skipped stages emit nothing
    repo.set_checkpoint(pid, "recon", {"status": "done"})
    assert run_stage(ctx, "recon", fake_stage) == "skipped"
    assert len(repo.list_events(kind="stage_start")) == 1