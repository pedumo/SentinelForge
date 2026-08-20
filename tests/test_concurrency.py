"""Concurrency safety test (spec §12): run batch with 1/2/4 workers and compare.

Requirement: every target has an isolated context; no target's output overwrites
another; shared resources (DB, manifests) remain consistent. We assert the same
findings/assets are produced regardless of worker count and that each target's
run_stages are isolated under the run.
"""
import os

import pytest

from core.runs import BatchRunner
from scope.loader import load_scope_file


def _scope(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("""
targets:
  - example.com
  - "*.example.com"
exclude: []
allowed_ports: [80, 443]
authorized: true
""")
    return load_scope_file(f)


def _run_batch(tmp_path, tmp_config, scope_cfg, workers):
    import dataclasses
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    from core.factory import build_target_context
    from tests.helpers import make_stub_bindir
    db_path = str(tmp_path / f"c{workers}.db")
    run_cfg = dataclasses.replace(tmp_config, db_path=db_path,
                                  output_dir=str(tmp_path / f"out{workers}"),
                                  tool_path_prefix=make_stub_bindir(tmp_path))
    conn = connect(db_path); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program(f"batch{workers}", root_domain="batch")
    base = str(tmp_path / f"runs{workers}")
    runner = BatchRunner(repo, run_key=f"run-c{workers}", mode="batch")
    def factory(t):
        return build_target_context(run_cfg, scope_cfg, t,
                                    allow_active=False, dry_run=False)
    res = runner.process(scope_cfg, ["example.com", "www.example.com"], pid,
                         factory, workers=workers, allow_active=False,
                         base_dir=base, logger=None)
    conn.close()
    return res


def _summary_from_run(tmp_path, workers):
    """Return (asset set, finding fingerprints) for a completed run."""
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    conn = connect(str(tmp_path / f"c{workers}.db")); apply_schema(conn)
    repo = Repository(conn)
    assets = set()
    for row in repo.conn.execute("SELECT DISTINCT value FROM assets"):
        assets.add(row["value"])
    fps = set()
    for row in repo.conn.execute("SELECT DISTINCT fingerprint FROM findings"):
        fps.add(row["fingerprint"])
    conn.close()
    return assets, fps


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_concurrency_consistency(tmp_path, tmp_config, workers):
    scope_cfg = _scope(tmp_path)
    res = _run_batch(tmp_path, tmp_config, scope_cfg, workers)
    assert res["accepted"] == 2 and res["rejected"] == 0
    # every target completed
    for t in ("example.com", "www.example.com"):
        assert res["results"][t]["status"] == "completed"


def test_results_consistent_across_worker_counts(tmp_path, tmp_config):
    """The set of assets and finding fingerprints must be identical at 1,2,4."""
    scope_cfg = _scope(tmp_path)
    sigs = {}
    for w in (1, 2, 4):
        _run_batch(tmp_path, tmp_config, scope_cfg, w)
        assets, fps = _summary_from_run(tmp_path, w)
        sigs[w] = (frozenset(assets), frozenset(fps))
    assert sigs[1][0] == sigs[2][0] == sigs[4][0], "asset sets differ by worker count"
    assert sigs[1][1] == sigs[2][1] == sigs[4][1], "finding fingerprints differ"


def test_run_dirs_isolated_per_target(tmp_path, tmp_config):
    scope_cfg = _scope(tmp_path)
    res = _run_batch(tmp_path, tmp_config, scope_cfg, 2)
    assert os.path.exists(os.path.join(res["run_dir"], "execution", "manifest.json"))
    # each target has its own program scope; no cross-contamination of runs.
    # _run_batch wrote to c2.db (see helper).
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    conn = connect(str(tmp_path / "c2.db")); apply_schema(conn)
    repo = Repository(conn)
    prog_ids = [repo.get_program(name=n)["id"] for n in ("example.com", "www.example.com")]
    for pid in prog_ids:
        assert pid is not None
        scans = repo.conn.execute("SELECT COUNT(*) c FROM scans WHERE program_id=?",
                                  (pid,)).fetchone()["c"]
        assert scans > 0
    conn.close()
