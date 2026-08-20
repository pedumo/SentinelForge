"""HuntHTTP client behavior tests against the local fixture server."""
from __future__ import annotations

import pytest

from hunting.client import HuntHTTP
from hunting.guard import ScopeDenied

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
    # scope the local fixture host
    c.repo.add_scope_rule(c.program_id, "ip", "127.0.0.1", excluded=False)
    c.config.rate["http_requests_per_second"] = 1000
    c.config.client["timeout"] = 5
    c.config.client["per_host_rps"] = 1000
    yield c
    conn.close()


def test_basic_get(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get(base_url(server) + "/ok")
    assert resp.ok
    assert resp.status_code == 200
    assert "hello world" in resp.body


def test_404_returns_status(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get(base_url(server) + "/missing")
    assert resp.status_code == 404
    assert resp.error is None


def test_in_scope_redirect_followed(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get(base_url(server) + "/redirect-in", follow_redirects=True)
    assert resp.status_code == 200
    assert resp.final_url.endswith("/ok")


def test_out_of_scope_redirect_not_followed(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get(base_url(server) + "/redirect-out", follow_redirects=True)
    assert resp.status_code == 302
    assert resp.final_url.endswith("/redirect-out")
    assert len(resp.history) >= 1  # redirect target recorded, not fetched


def test_out_of_scope_host_denied(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get("http://192.0.2.1/x")
    assert resp.error is not None
    assert "scope_denied" in resp.error


def test_active_gate_enforced_by_client(tmp_path, tmp_config, server):
    c, conn = build_context(tmp_path, tmp_config, program="127.0.0.1",
                            allow_active=False)
    c.repo.add_scope_rule(c.program_id, "ip", "127.0.0.1", excluded=False)
    c.config.rate["http_requests_per_second"] = 1000
    client = HuntHTTP(c, require_active=True)
    resp = client.get(base_url(server) + "/ok")
    assert "scope_denied" in (resp.error or "")
    conn.close()


def test_query_params_appended(ctx, server):
    client = HuntHTTP(ctx, require_active=False)
    resp = client.get(base_url(server) + "/plain", params={"a": "b", "c": "d"})
    assert resp.status_code == 200