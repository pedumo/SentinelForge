"""Recon stage: passive subdomain discovery with source attribution.

Tools: subfaster, assetfinder, amass, findomain (whichever are installed).
Output is normalized, deduplicated, and recorded with provenance. This stage is
PASSIVE: discovered assets are stored as status='unknown' and are never
auto-authorized for active testing.
"""
from __future__ import annotations

from core.context import Context
from core.normalize import normalize_domain, clean_line
from core.util import Workspace
from tools import adapters


def _available(ctx: Context) -> list[tuple[str, list[str] | None]]:
    """Return [(tool_name, argv_or_None)] for installed passive recon tools.

    subfaster (fast keyless passive enumeration) is the primary tool; the
    others remain optional additional sources when installed.
    """
    entries = []
    if ctx.has("subfaster"):
        entries.append(("subfaster", None))  # argv built per-domain below
    if ctx.has("assetfinder"):
        entries.append(("assetfinder", None))
    if ctx.has("amass"):
        entries.append(("amass", None))
    if ctx.has("findomain"):
        entries.append(("findomain", None))
    if not entries:
        ctx.logger.warn("recon_no_tools",
                        detail="none of subfaster/assetfinder/amass/findomain installed")
    return entries


def recon_stage(ctx: Context) -> str:
    engine = ctx.ensure_engine()
    program = ctx.repo.get_program(ctx.program_id)
    root = program["root_domain"] if program else None
    if not root:
        raise ValueError("recon requires a program root domain")

    # The root domain itself must be in scope for even passive recon to be useful.
    # (Discovery is passive, but we refuse to pivot on a root that isn't in scope.)
    root_norm = normalize_domain(root)
    if not root_norm or not engine.is_in_scope(root_norm):
        raise ValueError(f"root domain {root!r} is not in scope for program")

    tools = _available(ctx)
    scan_id = ctx.repo.start_scan(ctx.program_id, "recon", "passive",
                                  {"tools": [t for t, _ in tools]})

    collected: dict[str, set[str]] = {}
    ws = Workspace(ctx.output_dir, "recon")
    try:
        for tool_name, _ in tools:
            out_file = ws.path(f"{tool_name}.txt")
            argv = _build_argv(ctx, tool_name, root_norm, out_file)
            if ctx.guard_dry_run("recon", argv):
                return "dry_run"
            ctx.logger.info("recon_tool", program=ctx.program_name, tool=tool_name,
                            argv=" ".join(argv))
            run_id = ctx.repo.start_run(scan_id, tool_name, " ".join(argv))
            res = ctx.runner.run(argv)
            lines = _read_lines(out_file, res.stdout)
            collected.setdefault(tool_name, set()).update(lines)
            ctx.repo.finish_run(
                run_id, "ok" if res.ok else "failed", res.returncode,
                res.duration_ms, res.stdout_summary(), res.stderr_summary(),
                res.error, out_file,
            )
            if not res.ok:
                ctx.repo.log_error(ctx.program_id, "recon", tool_name, res.error
                                   or f"exit {res.returncode}")
                ctx.logger.warn("recon_tool_failed", tool=tool_name,
                                rc=res.returncode, error=res.error)
    finally:
        ws.cleanup()

    # Normalize + dedupe + attribute source. Only in-scope subdomains are
    # recorded: a discovered asset outside scope (or loopback/IP noise) is never
    # adopted into the program and never authorized for active testing.
    total = 0
    for tool_name, raw in collected.items():
        seen: set[str] = set()
        for line in raw:
            dom = normalize_domain(line)
            if not dom or not engine.is_in_scope(dom):
                continue
            if dom in seen:
                continue
            seen.add(dom)
            ctx.repo.upsert_subdomain(ctx.program_id, dom, tool_name,
                                      parent_domain=root_norm,
                                      resolution_status=None)
            total += 1
    ctx.repo.finish_scan(scan_id, "completed", f"recorded {total} subdomains")
    return f"recon_complete:{total}"


def _build_argv(ctx: Context, tool_name: str, domain: str, out_file: str) -> list[str]:
    if tool_name == "subfaster":
        return adapters.subfaster(domain, out_file)
    if tool_name == "assetfinder":
        return adapters.assetfinder(domain)
    if tool_name == "amass":
        return adapters.amass(domain, out_file, timeout=int(ctx.config.timeouts["subprocess"]))
    if tool_name == "findomain":
        return adapters.findomain(domain)
    raise ValueError(f"unknown recon tool {tool_name}")


def _read_lines(out_file: str, stdout: str) -> list[str]:
    """Prefer file output if the tool wrote one; else use captured stdout."""
    if out_file:
        try:
            with open(out_file) as f:
                lines = [clean_line(l) for l in f]
                if any(lines):
                    return [l for l in lines if l]
        except FileNotFoundError:
            pass
    return [l for l in (clean_line(x) for x in stdout.splitlines()) if l]
