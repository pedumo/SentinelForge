"""Port/service discovery stage (ACTIVE).

Scope-aware: each host passes require_active() before scanning. Config-driven
rate, concurrency, timeout, and port profile. No stealth/evasion flags are used —
this is standard, authorized, rate-limited scanning.
"""
from __future__ import annotations

import re

from core.context import Context
from core.normalize import normalize_domain
from core.util import Workspace
from scanning.gate import require_active, ActiveDenied
from tools import adapters


def ports_stage(ctx: Context) -> str:
    engine = ctx.ensure_engine()
    if not (ctx.has("naabu") or ctx.has("nmap")):
        raise RuntimeError("neither naabu nor nmap installed; ports stage disabled")
    # Stage-level authorization gate (allow-active + program authorized).
    require_active(ctx, ctx.program_name)

    targets = sorted({s["fqdn"] for s in ctx.repo.list_subdomains(ctx.program_id)
                      if engine.is_in_scope(s["fqdn"])})
    if not targets:
        return "ports_no_targets"

    profile = ctx.config.ports.get("default_profile", "top-1000")
    ports = _resolve_ports(ctx, profile)
    scan_id = ctx.repo.start_scan(ctx.program_id, "ports", "active",
                                  {"profile": profile, "targets": len(targets)})
    ws = Workspace(ctx.output_dir, "ports")
    opened = 0
    denied = 0
    try:
        host_file = ws.write_lines("hosts.txt", targets)
        if ctx.has("naabu"):
            rate = int(ctx.config.rate["port_scan_packets_per_second"])
            conc = int(ctx.config.concurrency["port_scan_workers"])
            timeout = int(ctx.config.timeouts["port_scan"])
            argv = adapters.naabu(host_file, ports, rate, conc, timeout)
            if ctx.guard_dry_run("ports", argv):
                return "dry_run"
            run_id = ctx.repo.start_run(scan_id, "naabu", " ".join(argv))
            res = ctx.runner.run(argv, timeout=timeout + 60)
            opened = _store_naabu(ctx, res.stdout)
            ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                res.duration_ms, res.stdout_summary(),
                                res.stderr_summary(), res.error)
        else:
            # nmap fallback, per host (smaller blast radius)
            for host in targets:
                try:
                    require_active(ctx, host)
                except ActiveDenied as e:
                    denied += 1
                    ctx.logger.warn("ports_skip", host=host, reason=e.reason)
                    continue
                host_id = ctx.repo.upsert_host(ctx.program_id, host, None)
                argv = adapters.nmap(host, ports, int(ctx.config.timeouts["port_scan"]))
                run_id = ctx.repo.start_run(scan_id, "nmap", " ".join(argv))
                res = ctx.runner.run(argv, timeout=ctx.config.timeouts["subprocess"])
                n = _store_nmap(ctx, host_id, res.stdout)
                opened += n
                ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                                    res.duration_ms, res.stdout_summary(),
                                    res.stderr_summary(), res.error)
        ctx.repo.finish_scan(scan_id, "completed", f"opened {opened} ports, denied {denied}")
        return f"ports_complete:{opened}"
    finally:
        ws.cleanup()


def _resolve_ports(ctx: Context, profile: str) -> str:
    profs = ctx.config.ports.get("profiles", {})
    if profile in profs:
        return profs[profile]
    # allow inline port list like "80,443,8080" or "1-1024"
    if re.match(r"^[\d,\-]+$", profile or ""):
        return profile
    return profs.get("top-1000", "1-1024,3306,3389,5432,6379,8080,8443,8888,9200,27017")


def _store_naabu(ctx: Context, stdout: str) -> int:
    n = 0
    for line in stdout.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        host, _, port = line.rpartition(":")
        if not host or not port.isdigit():
            continue
        host_n = normalize_domain(host)
        if not host_n or not ctx.ensure_engine().is_in_scope(host_n):
            continue
        host_id = ctx.repo.upsert_host(ctx.program_id, host_n, None)
        ctx.repo.upsert_port(host_id, int(port), service=None)
        n += 1
    return n


def _store_nmap(ctx: Context, host_id: int, stdout: str) -> int:
    n = 0
    for line in stdout.splitlines():
        m = re.match(r"^\d+/tcp\s+open\s+(\S+)(?:\s+(.*))?$", line.strip())
        if not m:
            continue
        port = int(line.split("/")[0])
        service = m.group(1)
        ctx.repo.upsert_port(host_id, port, service=service)
        n += 1
    return n
