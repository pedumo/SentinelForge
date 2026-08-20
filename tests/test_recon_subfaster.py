"""Recon stage tool selection: subfaster is the primary enumerator."""
from __future__ import annotations

import os

from core.stages import build_stages

from tests.helpers import build_context, make_stub_bindir


def _make_context(tmp_path, tmp_config, bindir):
    c, conn = build_context(
        tmp_path, tmp_config, program="example.com",
        include_rule=True, authorize=True, allow_active=True)
    from tools.discovery import discover_tools
    c.tools = discover_tools(enabled=c.config.tools_enabled,
                             path_prefix=bindir, strict_prefix=True,
                             logger=c.logger)
    return c, conn


def _run_recon(c):
    return build_stages(c).run(c, ["recon"])


def test_subfaster_used_when_installed(tmp_path, tmp_config):
    bindir = make_stub_bindir(tmp_path)
    c, conn = _make_context(tmp_path, tmp_config, bindir)
    try:
        assert c.has("subfaster")
        res = _run_recon(c)
        assert res["recon"].startswith("recon_complete")
        rows = c.repo.list_subdomains(c.program_id)
        names = {r["fqdn"] for r in rows}
        assert "www.example.com" in names
        assert "api.example.com" in names
        sources = {r["source"] for r in rows}
        assert "subfaster" in sources
    finally:
        conn.close()


def test_assetfinder_fallback_when_subfaster_absent(tmp_path, tmp_config):
    bindir = make_stub_bindir(tmp_path)
    c, conn = _make_context(tmp_path, tmp_config, bindir)
    os.remove(os.path.join(bindir, "subfaster"))
    try:
        from tools.discovery import discover_tools
        c.tools = discover_tools(enabled=c.config.tools_enabled,
                                 path_prefix=bindir, strict_prefix=True,
                                 logger=c.logger)
        assert not c.has("subfaster") and c.has("assetfinder")
        res = _run_recon(c)
        assert res["recon"].startswith("recon_complete")
        sources = {r["source"] for r in c.repo.list_subdomains(c.program_id)}
        assert "assetfinder" in sources
    finally:
        conn.close()