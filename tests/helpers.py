"""Shared helpers for integration tests: stub tools + context builder."""
import os
import stat
from pathlib import Path

DISPATCH = Path(__file__).resolve().parent / "stubs" / "dispatch.py"

STUB_TOOLS = ["subfinder", "subfaster", "assetfinder", "amass", "findomain", "dnsx", "httpx",
              "gau", "waybackurls", "katana", "naabu", "nmap", "nuclei",
              "whatweb", "wafw00f"]


def make_stub_bindir(tmp_path) -> str:
    """Create a bin dir with symlinks named after each tool -> dispatch.py."""
    bindir = tmp_path / "stubbin"
    bindir.mkdir(parents=True, exist_ok=True)
    for name in STUB_TOOLS:
        target = bindir / name
        if target.exists():
            continue
        os.symlink(str(DISPATCH), target)
        os.chmod(target, os.stat(DISPATCH).st_mode | stat.S_IEXEC)
    return str(bindir)


def build_context(tmp_path, tmp_config, program="example.com",
                  include_rule=True, authorize=True, allow_active=True):
    """Return (context, db_conn) wired to stub tools and a fresh program."""
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    from logs.logger import HuntLogger
    from tools.discovery import discover_tools
    from core.context import Context

    bindir = make_stub_bindir(tmp_path)
    tmp_config.tool_path_prefix = bindir
    tmp_config.output_dir = str(tmp_path / "out")

    db_path = str(tmp_path / "itest.db")
    conn = connect(db_path)
    apply_schema(conn)
    repo = Repository(conn)

    logger = HuntLogger(json_path=str(tmp_path / "itest.log"), level="INFO")
    tools = discover_tools(enabled=tmp_config.tools_enabled, path_prefix=bindir,
                           logger=logger)
    pid = repo.get_or_create_program(program, root_domain=program)
    repo.set_active_authorization(pid, authorize)
    if include_rule:
        repo.add_scope_rule(pid, "domain", program, excluded=False)
        repo.add_scope_rule(pid, "subdomain", f"vpn.{program}", excluded=True)

    ctx = Context(config=tmp_config, logger=logger, repo=repo, tools=tools,
                  program_id=pid, program_name=program,
                  allow_active=allow_active, dry_run=False)
    ctx.conn = conn
    return ctx, conn
