"""Batch runner + target queue + run isolation + manifest tests."""
import os

import pytest

from core.runs import BatchRunner, new_run_key, make_run_dir, ST_SKIPPED
from scope.loader import load_scope_file, engine_from_scope
from scope.engine import OUT_OF_SCOPE


def _write_scope(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("""
targets:
  - example.com
  - "*.example.com"
exclude:
  - "admin.example.com"
allowed_ports: [80, 443]
authorized: true
""")
    return load_scope_file(f)


@pytest.fixture()
def scope_cfg(tmp_path):
    return _write_scope(tmp_path)


def _make_factory(tmp_path, tmp_config, scope_cfg, db_path):
    """Factory bound to the same DB the batch master repo writes to, so the
    per-target contexts and the shared repo agree on state. Uses stub tools so
    tests are hermetic (no real network tools are ever executed)."""
    import dataclasses
    from core.factory import build_target_context
    from tests.helpers import make_stub_bindir
    run_cfg = dataclasses.replace(tmp_config, db_path=db_path,
                                  output_dir=str(tmp_path / "out"),
                                  tool_path_prefix=make_stub_bindir(tmp_path))
    def factory(target):
        return build_target_context(run_cfg, scope_cfg, target,
                                    allow_active=True, dry_run=False)
    return factory


def test_queue_rejects_out_of_scope_target(tmp_path, tmp_config, scope_cfg):
    from core.factory import build_target_context
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    conn = connect(str(tmp_path / "q.db")); apply_schema(conn)
    repo = Repository(conn)
    runner = BatchRunner(repo, run_key="run-test-reject", mode="batch")
    engine = engine_from_scope(scope_cfg)
    # A target that is excluded -> rejected
    status, reason = engine.decide("admin.example.com")
    assert status == OUT_OF_SCOPE
    conn.close()


def test_batch_process_valid_target(tmp_path, tmp_config, scope_cfg):
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    conn = connect(str(tmp_path / "b.db")); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program("batch", root_domain="batch")

    base_dir = str(tmp_path / "runs")
    runner = BatchRunner(repo, run_key="run-test-batch", mode="batch")
    res = runner.process(scope_cfg, ["example.com"], pid,
                         _make_factory(tmp_path, tmp_config, scope_cfg, str(tmp_path / "b.db")),
                         workers=2, allow_active=False, base_dir=base_dir,
                         logger=None)
    assert res["accepted"] == 1 and res["rejected"] == 0
    assert os.path.exists(os.path.join(res["run_dir"], "execution", "manifest.json"))
    # target reached a terminal state
    targets = repo.list_targets(pid)
    assert len(targets) == 1
    assert targets[0]["state"] not in ("DISCOVERED", "SKIPPED")
    conn.close()


def test_batch_blocks_out_of_scope_without_stopping(tmp_path, tmp_config, scope_cfg):
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    conn = connect(str(tmp_path / "b2.db")); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program("batch2", root_domain="batch2")
    base_dir = str(tmp_path / "runs2")
    runner = BatchRunner(repo, run_key="run-test-block", mode="batch")
    res = runner.process(scope_cfg, ["example.com", "admin.example.com", "evil.org"],
                         pid, _make_factory(tmp_path, tmp_config, scope_cfg, str(tmp_path / "b2.db")),
                         workers=2, allow_active=False, base_dir=base_dir,
                         logger=None)
    assert res["accepted"] == 1
    assert res["rejected"] == 2  # admin excluded, evil.org unknown
    # blocked target recorded as SKIPPED
    targets = {t["value"]: t["state"] for t in repo.list_targets(pid)}
    assert targets["admin.example.com"] == ST_SKIPPED
    assert targets["evil.org"] == ST_SKIPPED
    # in-scope target still processed
    assert targets["example.com"] in ("RESOLVED", "HTTP_PROBED", "CRAWLED", "TRIAGED", "REPORTED")
    conn.close()


def test_manifest_records_blocked(tmp_path, tmp_config, scope_cfg):
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    from core.manifest import ExecutionManifest
    conn = connect(str(tmp_path / "m.db")); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program("m", root_domain="m")
    base_dir = str(tmp_path / "runsm")
    runner = BatchRunner(repo, run_key="run-test-man", mode="batch")
    res = runner.process(scope_cfg, ["evil.org"], pid,
                         _make_factory(tmp_path, tmp_config, scope_cfg, str(tmp_path / "m.db")),
                         workers=1, allow_active=False, base_dir=base_dir,
                         logger=None)
    manifest = ExecutionManifest(res["run_dir"])
    statuses = {e["status"] for e in manifest.entries}
    assert "BLOCKED" in statuses
    conn.close()


def test_new_run_key_unique():
    assert new_run_key() != new_run_key()


def test_make_run_dir_creates_subdirs(tmp_path):
    d = make_run_dir(str(tmp_path), "run-x")
    assert os.path.isdir(os.path.join(d, "execution"))
    assert os.path.isdir(os.path.join(d, "failures"))
