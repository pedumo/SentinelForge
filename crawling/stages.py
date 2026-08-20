"""URL discovery stage.

Clear separation of URL sources:
  - historical : gau, waybackurls  (past endpoints from archive/APIs)
  - crawl      : katana            (current crawl of in-scope hosts)
Discovered endpoints are recorded with their source and normalized for dedup.
This stage is passive discovery; nothing here authorizes active testing.
"""
from __future__ import annotations

from core.context import Context
from core.normalize import normalize_domain, normalize_url, clean_line
from core.util import Workspace
from tools import adapters


def urls_stage(ctx: Context) -> str:
    engine = ctx.ensure_engine()
    root = ctx.program_name
    scan_id = ctx.repo.start_scan(ctx.program_id, "urls", "passive", {})
    ws = Workspace(ctx.output_dir, "urls")
    stored = 0
    try:
        # --- historical: gau + waybackurls (per root domain) ---
        for tool in ("gau", "waybackurls"):
            if not ctx.has(tool):
                ctx.logger.info("url_tool_missing", tool=tool)
                continue
            argv = (adapters.gau(root) if tool == "gau" else adapters.waybackurls(root))
            if ctx.guard_dry_run("urls", argv):
                return "dry_run"
            run_id = ctx.repo.start_run(scan_id, tool, " ".join(argv))
            res = ctx.runner.run(argv, timeout=ctx.config.timeouts["subprocess"])
            lines = [clean_line(l) for l in res.stdout.splitlines() if clean_line(l)]
            n = _store_urls(ctx, lines, "historical")
            stored += n
            ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                res.duration_ms, res.stdout_summary(), res.stderr_summary(),
                                res.error)

        # --- crawl: katana (in-scope hosts) ---
        if ctx.has("katana"):
            targets = sorted({s["fqdn"] for s in ctx.repo.list_subdomains(ctx.program_id)
                              if engine.is_in_scope(s["fqdn"])})
            if targets:
                host_file = ws.write_lines("crawl_hosts.txt", targets)
                argv = adapters.katana(
                    host_file,
                    threads=ctx.config.concurrency["http_threads"],
                    rate_limit=int(ctx.config.rate["http_requests_per_second"]),
                )
                if ctx.guard_dry_run("urls", argv):
                    return "dry_run"
                run_id = ctx.repo.start_run(scan_id, "katana", " ".join(argv))
                res = ctx.runner.run(argv, timeout=ctx.config.timeouts["subprocess"])
                lines = [clean_line(l) for l in res.stdout.splitlines() if clean_line(l)]
                n = _store_urls(ctx, lines, "crawl")
                stored += n
                ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                    res.duration_ms, res.stdout_summary(),
                                    res.stderr_summary(), res.error)
        ctx.repo.finish_scan(scan_id, "completed", f"stored {stored} URLs")
        return f"urls_complete:{stored}"
    finally:
        ws.cleanup()


def _store_urls(ctx: Context, lines: list[str], source: str) -> int:
    engine = ctx.ensure_engine()
    n = 0
    for line in lines:
        if not line or line.startswith("#"):
            continue
        host = normalize_domain(line)
        if not host or not engine.is_in_scope(host):
            continue
        norm = normalize_url(line)
        host_id = ctx.repo.upsert_host(ctx.program_id, host, None)
        asset_id = ctx.repo.upsert_asset(ctx.program_id, host, "subdomain", source)
        ctx.repo.upsert_url(ctx.program_id, norm, source, asset_id=asset_id,
                            host_id=host_id)
        n += 1
    return n
