"""Scope-guard tests: every hunting request must pass authorization."""
from __future__ import annotations

import pytest

from hunting.guard import authorize_request, host_of_url, ScopeDenied

from tests.helpers import build_context


@pytest.fixture()
def ctx(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=True)
    yield c
    conn.close()


def test_host_of_url_normalizes(ctx):
    assert host_of_url("https://EXAMPLE.com:8443/x?y=1") == "example.com"
    assert host_of_url("http://127.0.0.1:8080/") == "127.0.0.1"


def test_host_of_url_rejects_bad_scheme(ctx):
    with pytest.raises(ScopeDenied):
        host_of_url("ftp://example.com/x")
    with pytest.raises(ScopeDenied):
        host_of_url("not a url")


def test_authorize_in_scope(ctx):
    assert authorize_request(ctx, "https://example.com/x") == "example.com"


def test_authorize_out_of_scope_denied(ctx):
    with pytest.raises(ScopeDenied):
        authorize_request(ctx, "https://evil.com/x")


def test_authorize_excluded_subdomain_denied(ctx):
    with pytest.raises(ScopeDenied):
        authorize_request(ctx, "https://vpn.example.com/x")


def test_authorize_active_requires_flag(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=False, authorize=True)
    try:
        with pytest.raises(ScopeDenied) as ei:
            authorize_request(c, "https://example.com/x", require_active=True)
        assert "allow-active" in str(ei.value)
    finally:
        conn.close()


def test_authorize_active_requires_program_authorization(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=True, authorize=False)
    try:
        with pytest.raises(ScopeDenied) as ei:
            authorize_request(c, "https://example.com/x", require_active=True)
        assert "active_testing_authorized" in str(ei.value)
    finally:
        conn.close()


def test_authorize_passive_allowed_without_active(tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, program="example.com",
                            allow_active=False, authorize=False)
    try:
        host = authorize_request(c, "https://example.com/x", require_active=False)
        assert host == "example.com"
        with pytest.raises(ScopeDenied):
            authorize_request(c, "https://example.com/x", require_active=True)
    finally:
        conn.close()