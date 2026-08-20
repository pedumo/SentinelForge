"""Nuclei automated detection stage (ACTIVE).

Runs only on in-scope, authorized targets. Results are normalized, fingerprinted
strongly, and stored as status='new' (a scanner match is never auto-verified).
Raw finding JSON is preserved as evidence.
"""
from __future__ import annotations

import json
import os

from core.context import Context
from core.dedup import finding_fingerprint
from core.normalize import normalize_domain
from core.util import Workspace
from scanning.gate import require_active
from tools import adapters

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def scan_stage(ctx: Context) -> str:
    if not ctx.has("nuclei"):
        raise RuntimeError("nuclei not installed; scan stage disabled")
    # Stage-level authorization gate (allow-active + program authorized).
    require_active(ctx, ctx.program_name)
    engine = ctx.ensure_engine()
    urls = ctx.repo.list_urls(ctx.program_id)
    in_scope_urls = [u["url"] for u in urls if engine.is_in_scope(_host(u["url"]))]
    scan_id = ctx.repo.start_scan(ctx.program_id, "scan", "active",
                                  {"url_count": len(in_scope_urls)})
    ws = Workspace(ctx.output_dir, "scan")
    try:
        out_file = ws.path("nuclei.json")
        if in_scope_urls:
            list_file = ws.write_lines("urls.txt", in_scope_urls)
        else:
            list_file = None

        sev = [s for s in ctx.config.nuclei.get("severity", [])]
        tags = list(ctx.config.nuclei.get("tags") or [])
        tech_aware = bool(ctx.config.nuclei.get("tech_aware", True))
        if tech_aware:
            tags += _tech_tags(ctx)
        argv = adapters.nuclei(
            list_file,
            None if list_file else ctx.program_name,
            out_file,
            severity=sev or ["low", "medium", "high", "critical"],
            rate_limit=int(ctx.config.nuclei.get("rate_limit", 150)),
            bulk_size=int(ctx.config.nuclei.get("bulk_size", 25)),
            concurrency=int(ctx.config.nuclei.get("concurrency", 50)),
            tags=tags or None,
            exclude_templates=ctx.config.nuclei.get("exclude_templates") or None,
            include_templates=ctx.config.nuclei.get("include_templates") or None,
        )
        if ctx.guard_dry_run("scan", argv):
            return "dry_run"
        run_id = ctx.repo.start_run(scan_id, "nuclei", " ".join(argv))
        res = ctx.runner.run(argv, timeout=ctx.config.timeouts["subprocess"])
        raw = ""
        if os.path.exists(out_file):
            raw = open(out_file).read()
        elif res.stdout:
            raw = res.stdout
        findings, evidences = _ingest(ctx, raw, scan_id)
        ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                            res.duration_ms, res.stdout_summary(), res.stderr_summary(),
                            res.error, out_file)
        ctx.repo.finish_scan(scan_id, "completed",
                             f"{findings} findings, {evidences} evidence rows")
        if not res.ok:
            ctx.logger.warn("nuclei_nonzero", rc=res.returncode,
                            detail=res.stderr_summary())
        return f"scan_complete:{findings}"
    finally:
        ws.cleanup()


def _host(url: str) -> str:
    return normalize_domain(url) or ""


def _tech_tags(ctx: Context) -> list[str]:
    """Nuclei tags for technologies detected on in-scope hosts (tech-aware
    targeting: only relevant templates run per asset)."""
    tags = []
    try:
        rows = ctx.repo.conn.execute(
            "SELECT DISTINCT name FROM technologies WHERE program_id=?",
            (ctx.program_id,))
    except Exception:  # noqa: BLE001
        return tags
    for r in rows:
        tech = (r["name"] or "").strip().lower()
        if not tech:
            continue
        tag = tech.split()[0].split("/")[0].rstrip(".")
        if tag and len(tag) >= 2 and tag not in tags:
            tags.append(tag)
    return tags[:20]


def _ingest(ctx: Context, raw: str, scan_id: int):
    findings = 0
    evidences = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        matched = obj.get("matched-at") or obj.get("url") or ""
        host = normalize_domain(obj.get("host") or matched)
        if not host or not ctx.ensure_engine().is_in_scope(host):
            continue
        info = obj.get("info") or {}
        if isinstance(info, str):
            try:
                info = json.loads(info)
            except json.JSONDecodeError:
                info = {}
        template_id = obj.get("template-id") or obj.get("template_id") or ""
        template_name = (info.get("name") if isinstance(info, dict) else None) or ""
        severity = (info.get("severity") if isinstance(info, dict) else None) or "unknown"
        finding_type = obj.get("type") or (info.get("classification", {}).get("cve-id") if isinstance(info, dict) else None) or ""
        fp = finding_fingerprint(program=ctx.program_name, url=matched,
                                 host=host, template_id=template_id,
                                 finding_type=finding_type)
        references = info.get("reference") if isinstance(info, dict) else None
        refs_json = json.dumps(references) if references else None
        fid = ctx.repo.insert_finding(
            ctx.program_id, fp, scan_id=scan_id, template_id=template_id,
            template_name=template_name, severity=_norm_severity(severity),
            matched_url=matched, host=host, endpoint=_endpoint(matched),
            parameter=_param(matched), finding_type=finding_type,
            raw_json=json.dumps(obj), source="nuclei", references_json=refs_json,
        )
        findings += 1
        # evidence: matched content + request/response if present
        body = obj.get("response") or obj.get("matched-at")
        ctx.repo.add_evidence(fid, "scanner", content=body,
                              source="nuclei",
                              path=obj.get("template-id"))
        evidences += 1
    return findings, evidences


def _norm_severity(sev: str) -> str:
    s = (sev or "").lower()
    if s == "info":
        return "informational"
    if s not in SEVERITY_ORDER:
        return "unknown"
    return s


def _endpoint(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return urlsplit(url if "://" in url else "https://" + url).path or ""
    except ValueError:
        return ""


def _param(url: str) -> str | None:
    from urllib.parse import urlsplit, parse_qsl
    try:
        qs = parse_qsl(urlsplit(url if "://" in url else "https://" + url).query,
                       keep_blank_values=True)
    except ValueError:
        return None
    return qs[0][0] if qs else None
