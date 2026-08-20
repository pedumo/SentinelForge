"""Dry-run safety (spec §25) + report integrity (spec §23)."""
import json
import os

import pytest


def test_dry_run_does_not_execute_scanner(tmp_path, tmp_config):
    """With dry_run=True, the active scan stage must NOT run and must store
    no findings (a dry run may never execute scanner commands)."""
    from tests.helpers import build_context
    from core.stages import build_stages
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    ctx.dry_run = True
    # seed recon/urls so the scan stage would otherwise have targets
    p = build_stages(ctx)
    p.run(ctx, ["recon", "urls"])
    res = p.run(ctx, ["scan"])
    assert res["scan"] == "dry_run"
    assert len(ctx.repo.list_findings(ctx.program_id)) == 0
    conn.close()


def test_dry_run_flag_on_batch(tmp_path, tmp_config):
    from scope.loader import load_scope_file
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    from core.runs import BatchRunner
    f = tmp_path / "scope.yaml"
    f.write_text("targets:\n  - example.com\nexclude: []\nauthorized: true\n")
    scope_cfg = load_scope_file(f)
    conn = connect(str(tmp_path / "dry.db")); apply_schema(conn)
    repo = Repository(conn)
    pid = repo.get_or_create_program("batch", root_domain="batch")
    runner = BatchRunner(repo, run_key="run-dry", mode="batch")
    def factory(t):
        from core.factory import build_target_context
        return build_target_context(tmp_config, scope_cfg, t, allow_active=False,
                                    dry_run=True)
    res = runner.process(scope_cfg, ["example.com"], pid, factory, workers=1,
                         allow_active=False, dry_run=True,
                         base_dir=str(tmp_path / "runs"), logger=None)
    assert res["results"]["example.com"]["status"] == "dry_run"
    conn.close()


def test_report_integrity_passes_when_consistent(tmp_path, tmp_config):
    from tests.helpers import build_context
    from reporting.bundle import report_integrity_check
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    # no verified findings -> report must claim 0 verified
    rows = []
    buckets = {"verified": 0, "manual-review": 0, "false-positives": 0, "other": 0}
    out = report_integrity_check(ctx.program_name, rows, buckets)
    assert out["integrity_status"] == "PASS"
    assert out["verified_claimed"] == out["verified_actual"] == 0
    conn.close()


def test_report_integrity_fails_on_mismatch(tmp_path, tmp_config):
    """A report claiming 3 verified when the DB has none must be flagged."""
    from tests.helpers import build_context
    from reporting.bundle import report_integrity_check
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    rows = []  # DB has no findings
    buckets = {"verified": 3, "manual-review": 0, "false-positives": 0, "other": 0}
    out = report_integrity_check(ctx.program_name, rows, buckets)
    assert out["integrity_status"] == "REPORT_INTEGRITY_FAILURE"
    conn.close()


def test_bundle_emits_required_machine_files(tmp_path, tmp_config):
    from tests.helpers import build_context
    from reporting.bundle import generate_bundle
    ctx, conn = build_context(tmp_path, tmp_config, allow_active=True)
    base = str(tmp_path / "bundle")
    paths = generate_bundle(ctx, base)
    for key in ("execution", "failures", "manual_review", "integrity"):
        assert os.path.exists(paths[key]), key
        json.load(open(paths[key]))  # must be valid JSON
    conn.close()
