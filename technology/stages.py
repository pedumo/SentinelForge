"""Technology intelligence: whatweb + wafw00f on in-scope hosts.

Output is parsed defensively (tool schemas vary). Technologies are stored with
source and confidence; nothing here is fabricated.
"""
from __future__ import annotations

import json
import os

from core.context import Context
from core.normalize import normalize_domain
from core.util import Workspace
from tools import adapters


def tech_stage(ctx: Context) -> str:
    engine = ctx.ensure_engine()
    targets = sorted({s["fqdn"] for s in ctx.repo.list_subdomains(ctx.program_id)
                      if engine.is_in_scope(s["fqdn"])})
    if not targets:
        return "tech_no_targets"
    scan_id = ctx.repo.start_scan(ctx.program_id, "tech", "passive",
                                  {"targets": len(targets)})
    ws = Workspace(ctx.output_dir, "tech")
    stored = 0
    try:
        for host in targets:
            host_id = ctx.repo.upsert_host(ctx.program_id, host, None)
            url = f"https://{host}"
            if ctx.has("whatweb"):
                log = ws.path(f"whatweb_{_safe(host)}.json")
                argv = adapters.whatweb(url, log)
                if ctx.guard_dry_run("tech", argv):
                    return "dry_run"
                run_id = ctx.repo.start_run(scan_id, "whatweb", " ".join(argv))
                res = ctx.runner.run(argv, timeout=ctx.config.timeouts["http"])
                stored += _store_whatweb(ctx, host_id, host, log, res.stdout)
                ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                    res.duration_ms, res.stdout_summary(),
                                    res.stderr_summary(), res.error, log)
            if ctx.has("wafw00f"):
                argv = adapters.wafw00f(url)
                if ctx.guard_dry_run("tech", argv):
                    return "dry_run"
                run_id = ctx.repo.start_run(scan_id, "wafw00f", " ".join(argv))
                res = ctx.runner.run(argv, timeout=ctx.config.timeouts["http"])
                stored += _store_wafw00f(ctx, host_id, host, res.stdout)
                ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                    res.duration_ms, res.stdout_summary(),
                                    res.stderr_summary(), res.error)
        ctx.repo.finish_scan(scan_id, "completed", f"stored {stored} technologies")
        return f"tech_complete:{stored}"
    finally:
        ws.cleanup()


def _safe(host: str) -> str:
    return host.replace(".", "_").replace(":", "_")


def _store_whatweb(ctx: Context, host_id: int, host: str, log: str, stdout: str) -> int:
    n = 0
    data = ""
    if log and os.path.exists(log):
        data = open(log).read()
    if not data:
        data = stdout
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        plugs = obj.get("plugins") or {}
        for name, meta in plugs.items():
            version = ""
            if isinstance(meta, dict):
                v = meta.get("version")
                if isinstance(v, list) and v:
                    version = str(v[0])
                elif v:
                    version = str(v)
            confidence = None
            if isinstance(meta, dict):
                c = meta.get("confidence")
                if c is not None:
                    confidence = float(c) / 100.0 if c > 1 else float(c)
            ctx.repo.add_technology(ctx.program_id, name, version or None,
                                    "whatweb", confidence=confidence, host_id=host_id)
            n += 1
    return n


def _store_wafw00f(ctx: Context, host_id: int, host: str, stdout: str) -> int:
    n = 0
    for line in stdout.splitlines():
        line = line.strip()
        if line.lower().startswith("the site") or "waf" in line.lower():
            if ":" in line:
                name = line.split(":", 1)[1].strip()
                ctx.repo.add_technology(ctx.program_id, name or "waf", None,
                                        "wafw00f", host_id=host_id)
                n += 1
    return n
