"""End-to-end pipeline tests using stub tools (no real binaries / no network)."""
import pytest

from core.stages import build_stages
from tests.helpers import build_context


@pytest.fixture()
def ctx(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config)
    yield c
    conn.close()


def test_passive_pipeline_populates_db(ctx):
    pipeline = build_stages(ctx)
    res = pipeline.run(ctx, ["recon", "dns", "http", "urls", "classify", "params", "tech"])

    assert res["recon"].startswith("recon_complete")
    assert res["dns"].startswith("dns_complete")
    assert res["http"].startswith("http_complete")
    assert res["urls"].startswith("urls_complete")

    subs = {s["fqdn"] for s in ctx.repo.list_subdomains(ctx.program_id)}
    # in-scope subdomains from stubs
    for expected in ["www.example.com", "api.example.com", "admin.example.com",
                     "cdn.example.com", "old.example.com", "dev.example.com"]:
        assert expected in subs, expected
    # out-of-scope / excluded / IP must NOT be stored as program subdomains
    assert "out-of-scope.example.org" not in subs
    assert "127.0.0.1" not in subs
    assert "vpn.example.com" not in subs  # excluded via scope rule

    # DNS records
    dns_rows = ctx.repo.conn.execute(
        "SELECT COUNT(*) c FROM dns_records").fetchone()["c"]
    assert dns_rows > 0

    # URLs with sources
    urls = ctx.repo.list_urls(ctx.program_id)
    sources = {u["source"] for u in urls}
    assert "historical" in sources and "crawl" in sources

    # interesting flags set by classifier
    interesting = ctx.repo.list_urls(ctx.program_id, interesting_only=True)
    assert len(interesting) >= 1

    # technologies
    tech = ctx.repo.conn.execute(
        "SELECT COUNT(*) c FROM technologies WHERE program_id=?",
        (ctx.program_id,)).fetchone()["c"]
    assert tech > 0


def test_checkpoint_skip_prevents_repeat(ctx):
    pipeline = build_stages(ctx)
    r1 = pipeline.run(ctx, ["recon"])
    assert r1["recon"].startswith("recon_complete")
    r2 = pipeline.run(ctx, ["recon"])
    assert r2["recon"] == "skipped"


def test_active_ports_requires_allow_active(tmp_path, tmp_config):
    from scanning.gate import ActiveDenied
    c, conn = build_context(tmp_path, tmp_config, allow_active=False)
    pipeline = build_stages(c)
    with pytest.raises(ActiveDenied):
        pipeline.run(c, ["ports"])
    conn.close()


def test_resume_recovers_failed_stage(tmp_path, tmp_config):
    """Interruption/failure simulation: a failed stage leaves no 'done'
    checkpoint; resume re-runs it while already-completed stages stay skipped."""
    from scanning.gate import ActiveDenied
    # First context: allow-active off -> active scan FAILS.
    c1, conn1 = build_context(tmp_path, tmp_config, allow_active=False)
    p1 = build_stages(c1)
    p1.run(c1, ["recon"])            # recon completes
    try:
        p1.run(c1, ["scan"])         # fails (no allow-active)
    except ActiveDenied:
        pass
    assert c1.repo.get_checkpoint(c1.program_id, "recon") == {"status": "done"}
    assert c1.repo.get_checkpoint(c1.program_id, "scan") is None  # not marked done
    conn1.close()

    # Second context: allow-active on -> resume re-runs scan only.
    c2, conn2 = build_context(tmp_path, tmp_config, allow_active=True)
    p2 = build_stages(c2)
    res = p2.run(c2, ["recon", "scan"])   # recon skipped, scan runs
    assert res["recon"] == "skipped"
    assert res["scan"].startswith("scan_complete")
    conn2.close()


def test_active_ports_works_when_authorized(ctx):
    pipeline = build_stages(ctx)
    pipeline.run(ctx, ["recon"])  # seed subdomains for ports to act on
    res = pipeline.run(ctx, ["ports"])
    assert res["ports"].startswith("ports_complete")
    ports = ctx.repo.conn.execute(
        "SELECT p.port, h.hostname FROM ports p JOIN hosts h ON h.id=p.host_id").fetchall()
    assert any(p["port"] == 443 for p in ports)
    # out-of-scope port 127.0.0.1:22 must not be stored
    assert not any(p["port"] == 22 for p in ports)


def test_scan_dedups_duplicates_and_filters_out_of_scope(ctx):
    pipeline = build_stages(ctx)
    pipeline.run(ctx, ["recon", "urls"])
    res = pipeline.run(ctx, ["scan"])
    assert res["scan"].startswith("scan_complete")

    rows = ctx.repo.list_findings(ctx.program_id)
    # stub emits 2 identical high SQLi (dedup to 1), 1 info, 1 out-of-scope 127.0.0.1
    high = [f for f in rows if f["severity"] == "high"]
    assert len(high) == 1
    infos = [f for f in rows if f["severity"] == "informational"]
    assert len(infos) == 1
    # out-of-scope finding (host 127.0.0.1) filtered
    assert all(f["host"] != "127.0.0.1" for f in rows)


def test_missing_tool_disables_stage(ctx):
    # httpx absent: the http stage falls back to the pure-Python prober
    # instead of being disabled (httpx is now optional).
    ctx.tools["httpx"].found = False
    pipeline = build_stages(ctx)
    res = pipeline.run(ctx, ["http"])
    assert res["http"] != "disabled"
    assert res["http"] in ("http_no_targets", "http_complete:0", "dry_run")


def test_triage_transition_enforced(ctx):
    from triage.engine import mark
    ctx.repo.insert_finding(ctx.program_id, "fp1", template_id="T",
                            severity="high", status="new")
    fid = ctx.repo.list_findings(ctx.program_id)[0]["id"]
    mark(ctx, fid, "confirmed")
    with pytest.raises(ValueError):
        mark(ctx, fid, "bogus")


def test_reports_generate(ctx):
    from reporting.report import generate_report
    ctx.repo.insert_finding(ctx.program_id, "fp2", template_id="CVE-1",
                            template_name="Test", severity="high", status="new",
                            matched_url="https://api.example.com/x", host="api.example.com")
    paths = generate_report(ctx)
    for p in paths.values():
        assert open(p).read().strip() != ""
