"""Pure-Python HTTP prober tests (httpx-free live host probing)."""
from __future__ import annotations

import pytest

from hunting.client import HuntHTTP

from tests.fixtures.http_server import (
    base_url, make_http_server, stop_http_server,
)
from tests.helpers import build_context, make_stub_bindir


@pytest.fixture()
def fixture_server():
    server, thread = make_http_server()
    yield server
    stop_http_server(server)


def _ctx(tmp_path, tmp_config, program="fixture.test"):
    c, conn = build_context(tmp_path, tmp_config, program=program,
                            include_rule=False, authorize=True, allow_active=True)
    pid = c.program_id
    c.repo.add_scope_rule(pid, "ip", "127.0.0.1", excluded=False)
    return c, conn


def test_probe_host_https_fallback_and_metadata(tmp_path, tmp_config, fixture_server):
    from httpintel.prober import probe_host
    c, conn = _ctx(tmp_path, tmp_config)
    try:
        port = fixture_server.server_address[1]
        client = HuntHTTP(c, require_active=False)
        res = probe_host(c, client, f"127.0.0.1:{port}")
        assert res is not None
        assert res.status_code == 200
        assert res.title == "Fixture App"
        assert res.host == "127.0.0.1"
        assert any("PHP" in t for t in res.techs)
        assert any("Fixture" in t for t in res.techs)
    finally:
        conn.close()


def test_probe_host_dead_host_returns_none(tmp_path, tmp_config):
    from httpintel.prober import probe_host
    c, conn = _ctx(tmp_path, tmp_config)
    try:
        client = HuntHTTP(c, require_active=False)
        res = probe_host(c, client, "127.0.0.1:1")
        assert res is None
    finally:
        conn.close()


def test_store_probes_persists_like_httpx(tmp_path, tmp_config, fixture_server):
    from httpintel.prober import probe_host, store_probes
    c, conn = _ctx(tmp_path, tmp_config)
    try:
        port = fixture_server.server_address[1]
        client = HuntHTTP(c, require_active=False)
        res = probe_host(c, client, f"127.0.0.1:{port}")
        stored = store_probes(c, [res])
        assert stored == 1
        urls = c.repo.list_urls(c.program_id)
        assert any(u["content_type"] == "text/html; charset=utf-8" for u in urls)
        assert any(u["title"] == "Fixture App" for u in urls)
        techs = c.repo.conn.execute(
            "SELECT name FROM technologies WHERE program_id=?",
            (c.program_id,)).fetchall()
        names = {t[0] for t in techs}
        assert "PHP/8.2" in names
    finally:
        conn.close()


def test_http_stage_uses_prober_when_httpx_absent(tmp_path, tmp_config,
                                                  fixture_server, monkeypatch):
    import os
    from core.stages import build_stages
    from httpintel import prober as prober_mod
    bindir = make_stub_bindir(tmp_path)
    c, conn = _ctx(tmp_path, tmp_config)
    try:
        os.remove(os.path.join(bindir, "httpx"))
        c.repo.upsert_subdomain(c.program_id, "127.0.0.1", "test")
        port = fixture_server.server_address[1]

        real = prober_mod.probe_program

        def fake_probe(ctx, hosts):
            return real(ctx, [f"127.0.0.1:{port}"])

        monkeypatch.setattr(prober_mod, "probe_program", fake_probe)
        from tools.discovery import discover_tools
        c.tools = discover_tools(enabled=c.config.tools_enabled,
                                 path_prefix=bindir, strict_prefix=True,
                                 logger=c.logger)
        assert not c.has("httpx")
        res = build_stages(c).run(c, ["http"])
        assert res["http"].startswith("http_complete")
        urls = c.repo.list_urls(c.program_id)
        assert any(u["title"] == "Fixture App" for u in urls)
    finally:
        conn.close()