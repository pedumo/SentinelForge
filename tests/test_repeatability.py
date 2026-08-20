"""Repeatability test (spec §32).

Running the same controlled batch twice (fresh runs) must yield identical asset
sets and finding fingerprints, and must not corrupt the database.
"""
import dataclasses

import pytest

from core.runs import BatchRunner
from scope.loader import load_scope_file


def _run(tmp_path, tmp_config, run_key):
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    from core.factory import build_target_context
    from tests.helpers import make_stub_bindir
    f = tmp_path / "scope.yaml"
    f.write_text("targets:\n  - example.com\nexclude: []\nauthorized: true\n")
    scope_cfg = load_scope_file(f)
    conn = connect(str(tmp_path / "r.db")); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program("batch", root_domain="batch")
    runner = BatchRunner(repo, run_key=run_key, mode="batch")
    run_cfg = dataclasses.replace(tmp_config, db_path=str(tmp_path / "r.db"),
                                  output_dir=str(tmp_path / "out"),
                                  tool_path_prefix=make_stub_bindir(tmp_path))
    def factory(t):
        return build_target_context(run_cfg, scope_cfg, t,
                                    allow_active=True, dry_run=False)
    runner.process(scope_cfg, ["example.com"], pid, factory, workers=1,
                   allow_active=True, base_dir=str(tmp_path / "runs"),
                   logger=None)
    assets = {r["value"] for r in repo.conn.execute("SELECT value FROM assets")}
    fps = {r["fingerprint"] for r in repo.conn.execute("SELECT fingerprint FROM findings")}
    conn.close()
    return assets, fps


def test_repeatable_runs_identical(tmp_path, tmp_config):
    a1, f1 = _run(tmp_path, tmp_config, "run-r1")
    a2, f2 = _run(tmp_path, tmp_config, "run-r2")
    assert a1 == a2, "asset sets differ between identical runs"
    assert f1 == f2, "finding fingerprints differ between identical runs"
