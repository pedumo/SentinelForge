"""Markdown + HTML report generation.

Reports are built ONLY from data actually present in the database (scope rules,
findings, evidence). Never fabricate evidence: if a finding has no evidence rows,
the report says so explicitly rather than inventing content.
"""
from __future__ import annotations

import html as _html
import os
from datetime import datetime, timezone

from core.context import Context
from triage.engine import SEVERITY_ORDER

SEVERITY_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "informational": "Informational", "unknown": "Unknown",
}


def _fmt_ts(s: str | None) -> str:
    if not s:
        return "n/a"
    return s.replace("T", " ")[:19]


def build_markdown(ctx: Context) -> str:
    prog = ctx.repo.get_program(ctx.program_id)
    findings = ctx.repo.list_findings(ctx.program_id)
    scope = ctx.repo.list_scope_rules(ctx.program_id)
    assets = ctx.repo.list_assets(ctx.program_id)
    confirmed = [f for f in findings if f["status"] in ("confirmed", "reported")]
    reported = [f for f in findings if f["status"] == "reported"]

    lines = []
    lines.append("# Security Assessment Report")
    lines.append("")
    lines.append(f"**Program:** {prog['name']}")
    lines.append(f"**Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    lines.append(f"**Active testing authorized:** {'yes' if prog['active_testing_authorized'] else 'no'}")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        f"This report summarizes findings for **{prog['name']}**. "
        f"Automated reconnaissance and scanning identified "
        f"**{len(findings)}** findings, of which **{len(reported)}** are "
        f"reported/resolved-tracked and **{len(confirmed)}** are confirmed."
    )
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    if scope:
        lines.append("| Type | Pattern | Excluded |")
        lines.append("|------|---------|----------|")
        for r in scope:
            lines.append(f"| {r['rule_type']} | `{r['pattern']}` | {'yes' if r['excluded'] else 'no'} |")
    else:
        lines.append("_No scope rules defined._")
    lines.append("")
    lines.append("## Affected Assets")
    lines.append("")
    if assets:
        lines.append(f"{len(assets)} asset(s) tracked.")
    else:
        lines.append("_No assets tracked._")
    lines.append("")
    lines.append("## Findings by Severity")
    lines.append("")
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    for sev in SEVERITY_ORDER:
        if sev in counts:
            lines.append(f"- **{SEVERITY_LABEL.get(sev, sev)}:** {counts[sev]}")
    lines.append("")
    lines.append("## Detailed Findings")
    lines.append("")
    if not findings:
        lines.append("_No findings recorded._")
    for i, f in enumerate(sorted(findings, key=lambda x: _sev_index(x["severity"]))):
        lines.append(f"### {i+1}. " + (f["template_name"] or f["template_id"] or "Untitled"))
        lines.append("")
        lines.append(f"- **Severity:** {SEVERITY_LABEL.get(f['severity'], f['severity'])}")
        lines.append(f"- **Status:** {f['status']}")
        lines.append(f"- **Template:** `{f['template_id'] or 'n/a'}`")
        lines.append(f"- **Matched URL:** `{f['matched_url'] or 'n/a'}`")
        lines.append(f"- **Host:** `{f['host'] or 'n/a'}`")
        if f["parameter"]:
            lines.append(f"- **Parameter:** `{f['parameter']}`")
        if f["finding_type"]:
            lines.append(f"- **Type:** `{f['finding_type']}`")
        lines.append(f"- **First seen:** {_fmt_ts(f['first_seen'])}")
        # references
        refs = _parse_refs(f["references_json"])
        if refs:
            lines.append("- **References:**")
            for r in refs:
                lines.append(f"  - {r}")
        lines.append("")
        lines.append("**Evidence:**")
        ev = ctx.repo.list_evidence(f["id"])
        if ev:
            lines.append("")
            lines.append("```")
            for e in ev[:3]:
                snippet = (e["content"] or "")[:400]
                lines.append(snippet)
            lines.append("```")
        else:
            lines.append("")
            lines.append("_No stored evidence for this finding (evidence may be pending "
                         "or unavailable)._")
        lines.append("")
    lines.append("## Reproduction Guidance")
    lines.append("")
    lines.append("Each finding above lists the matched URL and template. Reproduce by ")
    lines.append("re-running the template against the target in a controlled, authorized ")
    lines.append("environment and confirming the reported indicator.")
    lines.append("")
    lines.append("## Remediation")
    lines.append("")
    lines.append("Remediation is finding-specific; apply vendor guidance referenced by each ")
    lines.append("template and re-test after patching to confirm resolution.")
    lines.append("")
    lines.append("## Timeline")
    lines.append("")
    lines.append(f"- Report generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    lines.append("")
    return "\n".join(lines)


def _sev_index(sev: str) -> int:
    try:
        return SEVERITY_ORDER.index(sev)
    except ValueError:
        return len(SEVERITY_ORDER)


def _parse_refs(refs_json: str | None) -> list[str]:
    import json
    if not refs_json:
        return []
    try:
        val = json.loads(refs_json)
    except json.JSONDecodeError:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    if isinstance(val, dict):
        return [f"{k}: {v}" for k, v in val.items()]
    return [str(val)]


def build_html(ctx: Context) -> str:
    md = build_markdown(ctx)
    body = _md_to_html(md)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Hunt Report</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:900px;margin:24px auto;padding:0 20px;line-height:1.55;color:#222}}
 h1{{border-bottom:2px solid #111;padding-bottom:8px}}
 h2{{border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}}
 h3{{margin-top:20px}}
 table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ccc;padding:6px 10px;text-align:left}}
 code{{background:#f3f3f3;padding:1px 4px;border-radius:3px}}
 pre{{background:#f6f8fa;padding:12px;border-radius:6px;overflow:auto}}
</style></head><body>{body}</body></html>"""


def _md_to_html(md: str) -> str:
    """Small, safe markdown renderer for the report subset used above."""
    out = []
    in_code = False
    code_buf = []
    for raw in md.splitlines():
        line = raw
        if line.startswith("```"):
            if not in_code:
                in_code = True
                code_buf = []
            else:
                in_code = False
                out.append("<pre>" + _html.escape("\n".join(code_buf)) + "</pre>")
            continue
        if in_code:
            code_buf.append(line)
            continue
        line = _html.escape(line)
        if line.startswith("# "):
            out.append("<h1>" + _html.escape(raw[2:]) + "</h1>")
        elif line.startswith("## "):
            out.append("<h2>" + _html.escape(raw[3:]) + "</h2>")
        elif line.startswith("### "):
            out.append("<h3>" + _html.escape(raw[4:]) + "</h3>")
        elif line.startswith("| ") and "|" in line:
            out.append("<p>" + line + "</p>")
        elif line.startswith("- **"):
            out.append("<li>" + line + "</li>")
        elif line.startswith("- "):
            out.append("<li>" + line[2:] + "</li>")
        elif line.startswith("  - "):
            out.append("<li style='margin-left:24px'>" + line[4:] + "</li>")
        elif line.strip() == "":
            out.append("")
        elif line.startswith("_"):
            out.append("<p><em>" + line.strip("_") + "</em></p>")
        else:
            out.append("<p>" + line + "</p>")
    return "\n".join(out)


def build_finding_report(ctx: Context, finding_id: int) -> str:
    """Submission-ready markdown for a single finding.

    Built ONLY from data actually present (finding row, metadata, probes,
    evidence). Never fabricates reproduction steps or impact: sections that
    cannot be filled from real data say so explicitly.
    """
    import json

    f = ctx.repo.conn.execute(
        "SELECT * FROM findings WHERE id=? AND program_id=?",
        (finding_id, ctx.program_id)).fetchone()
    if not f:
        raise ValueError(f"finding {finding_id} not found for program {ctx.program_name}")

    meta = {}
    try:
        obj = json.loads(f["raw_json"] or "{}")
        if isinstance(obj, dict):
            meta = obj
    except json.JSONDecodeError:
        meta = {}

    lines = []
    title = (f["template_name"] or meta.get("title")
             or f["template_id"] or f["finding_type"] or "Untitled")
    lines.append(f"# {title}")
    lines.append("")
    lines.append(f"- **Severity:** {SEVERITY_LABEL.get(f['severity'], f['severity'])}")
    lines.append(f"- **Status:** {f['status']}")
    lines.append(f"- **Affected URL:** `{f['matched_url'] or f['host'] or 'n/a'}`")
    if f["endpoint"]:
        lines.append(f"- **Endpoint:** `{f['endpoint']}`")
    if f["parameter"]:
        lines.append(f"- **Parameter:** `{f['parameter']}`")
    lines.append(f"- **Source:** `{f['source']}`")
    lines.append(f"- **First seen:** {_fmt_ts(f['first_seen'])}")
    lines.append("")

    lines.append("## Description")
    lines.append("")
    desc = meta.get("description") or (
        "Structured description not recorded; see evidence below.")
    lines.append(str(desc))
    lines.append("")

    lines.append("## Impact")
    lines.append("")
    lines.append(str(meta.get("impact") or "_Impact not recorded for this finding._"))
    lines.append("")

    lines.append("## Reproduction")
    lines.append("")
    repro = ctx.repo.conn.execute(
        "SELECT p.method, p.url, p.payload, p.payload_category, p.status_code, "
        "p.elapsed_ms FROM probes p JOIN findings f ON f.id=? AND f.program_id=? "
        "JOIN candidates c ON c.id=p.candidate_id AND c.program_id=? "
        "WHERE p.program_id=? ORDER BY p.id", (finding_id, ctx.program_id,
                                               ctx.program_id, ctx.program_id)).fetchall()
    if repro:
        lines.append("The following requests were issued by the verification "
                     "engine (probe log):")
        lines.append("")
        lines.append("```")
        for p in repro[:12]:
            line = f"{p['method']} {p['url']}"
            if p["payload"]:
                line += f"  [payload={p['payload']!r}]"
            if p["payload_category"]:
                line += f"  [{p['payload_category']}]"
            line += f"  -> HTTP {p['status_code'] or 'n/a'} ({p['elapsed_ms']}ms)"
            lines.append(line)
        lines.append("```")
        if len(repro) > 12:
            lines.append(f"_(+ {len(repro) - 12} more probe rows in the database)_")
    else:
        lines.append("_No probe records for this finding; manual reproduction "
                     "steps are required._")
    lines.append("")

    lines.append("## Evidence")
    lines.append("")
    ev = ctx.repo.list_evidence(f["id"])
    if ev:
        lines.append("```")
        for e in ev[:5]:
            snippet = (e["content"] or "")[:500]
            lines.append(f"[{e['kind']}] {snippet}")
        lines.append("```")
    else:
        lines.append("_No stored evidence rows for this finding._")
    lines.append("")

    lines.append("## Remediation")
    lines.append("")
    lines.append(str(meta.get("remediation") or
                    "_Remediation not recorded; apply vendor guidance and re-test._"))
    lines.append("")

    refs = _parse_refs(f["references_json"]) or meta.get("references") or []
    if refs:
        lines.append("## References")
        lines.append("")
        for r in refs:
            lines.append(f"- {r}")
        lines.append("")
    lines.append("---")
    lines.append("_Generated by the hunt verification pipeline from stored "
                 "probe/evidence data._")
    return "\n".join(lines)


def generate_report(ctx: Context, outdir: str | None = None) -> dict[str, str]:
    outdir = outdir or os.path.join(ctx.config.output_dir, "reports")
    os.makedirs(outdir, exist_ok=True)
    prog = ctx.repo.get_program(ctx.program_id)
    slug = prog["name"].replace(".", "_").replace("/", "_")
    md_path = os.path.join(outdir, f"{slug}_report.md")
    html_path = os.path.join(outdir, f"{slug}_report.html")
    md = build_markdown(ctx)
    with open(md_path, "w") as f:
        f.write(md)
    with open(html_path, "w") as f:
        f.write(build_html(ctx))
    ctx.repo.insert_report(
        ctx.program_id, f"Assessment - {prog['name']}", "markdown",
        severity=None, impact=None, evidence_summary=None,
        reproduction=None, remediation=None, references_json=None,
        timeline=None, file_path=md_path,
    )
    ctx.repo.insert_report(
        ctx.program_id, f"Assessment - {prog['name']}", "html",
        severity=None, impact=None, evidence_summary=None,
        reproduction=None, remediation=None, references_json=None,
        timeline=None, file_path=html_path,
    )
    return {"markdown": md_path, "html": html_path}
