"""HTTP intelligence: fingerprint in-scope hosts and store metadata.

Uses httpx when installed (richer output: tech detection, TLS grab, CDN
detection). When httpx is absent, falls back to the built-in pure-Python
prober (httpintel/prober.py) so the pipeline never depends on a single tool.

httpx's JSON output is consumed defensively because the schema varies by
version (UNVERIFIED in this sandbox). We persist urls, hosts, and
technologies; any unrecognized fields are ignored, never fabricated.
"""
from __future__ import annotations

import json

from core.context import Context
from core.normalize import normalize_domain, normalize_url
from core.util import Workspace
from tools import adapters


def http_stage(ctx: Context) -> str:
    engine = ctx.ensure_engine()
    subs = ctx.repo.list_subdomains(ctx.program_id)
    targets = sorted({s["fqdn"] for s in subs if engine.is_in_scope(s["fqdn"])})
    if not targets:
        ctx.logger.info("http_no_targets", program=ctx.program_name)
        return "http_no_targets"
    if ctx.has("httpx"):
        return _httpx_path(ctx, targets)
    return _prober_path(ctx, targets)


def _prober_path(ctx: Context, targets: list[str]) -> str:
    """Pure-Python fallback: probe hosts with the scope-authorized client."""
    if ctx.dry_run:
        ctx.logger.info("dry_run", stage="http")
        return "dry_run"
    from httpintel.prober import probe_program, store_probes
    scan_id = ctx.repo.start_scan(ctx.program_id, "http", "passive",
                                  {"targets": len(targets), "mode": "prober"})
    try:
        results = probe_program(ctx, targets)
        stored = store_probes(ctx, results)
        ctx.repo.finish_scan(scan_id, "completed",
                             f"probed {len(results)} hosts ({stored} stored)")
        ctx.logger.info("http_prober_done", program=ctx.program_name,
                        probed=len(results), stored=stored)
        return f"http_complete:{stored}"
    except Exception as e:  # noqa: BLE001
        ctx.repo.finish_scan(scan_id, "failed", str(e))
        raise


def _httpx_path(ctx: Context, targets: list[str]) -> str:
    scan_id = ctx.repo.start_scan(ctx.program_id, "http", "passive",
                                  {"targets": len(targets)})
    ws = Workspace(ctx.output_dir, "http")
    try:
        host_file = ws.write_lines("hosts.txt", targets)
        argv = adapters.httpx_probe(
            host_file,
            threads=ctx.config.concurrency["http_threads"],
            rate_limit=int(ctx.config.rate["http_requests_per_second"]),
            timeout=int(ctx.config.timeouts["http"]),
        )
        if ctx.guard_dry_run("http", argv):
            return "dry_run"
        run_id = ctx.repo.start_run(scan_id, "httpx", " ".join(argv))
        res = ctx.runner.run(argv, timeout=ctx.config.timeouts["subprocess"])
        out_file = ws.path("httpx.json")
        # Prefer the file if httpx wrote one, else captured stdout.
        raw = ""
        try:
            with open(out_file) as f:
                raw = f.read()
        except FileNotFoundError:
            raw = res.stdout
        parsed = _parse_httpx(raw)
        stored = _store(ctx, parsed)
        ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                            res.duration_ms, res.stdout_summary(), res.stderr_summary(),
                            res.error, out_file)
        ctx.repo.finish_scan(scan_id, "completed", f"processed {len(parsed)} hosts")
        if not res.ok and not parsed:
            raise RuntimeError(f"httpx failed (rc={res.returncode})")
        return f"http_complete:{stored}"
    finally:
        ws.cleanup()


def _parse_httpx(raw: str) -> list[dict]:
    out = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _store(ctx: Context, parsed: list[dict]) -> int:
    engine = ctx.ensure_engine()
    stored = 0
    for obj in parsed:
        url = obj.get("url") or obj.get("input") or ""
        if not url:
            continue
        host = normalize_domain(obj.get("host") or url)
        if not host or not engine.is_in_scope(host):
            continue
        status = obj.get("status-code") or obj.get("status")
        ct = obj.get("content-type")
        title = obj.get("title")
        ip = obj.get("ip") or (obj.get("a")[0] if isinstance(obj.get("a"), list) and obj.get("a") else None)
        host_id = ctx.repo.upsert_host(ctx.program_id, host, ip)
        asset_id = ctx.repo.upsert_asset(ctx.program_id, host, "subdomain", "httpx")
        norm = normalize_url(url)
        ctx.repo.upsert_url(ctx.program_id, norm, "httpx", asset_id=asset_id,
                            host_id=host_id, status_code=status, content_type=ct,
                            title=title)
        # technologies
        techs = obj.get("tech") or obj.get("technology") or []
        if isinstance(techs, list):
            for t in techs:
                if isinstance(t, str):
                    ctx.repo.add_technology(ctx.program_id, t, None, "httpx",
                                            host_id=host_id)
        webserver = obj.get("webserver")
        if webserver:
            ctx.repo.add_technology(ctx.program_id, webserver, None, "httpx",
                                    host_id=host_id)
        stored += 1
    return stored
