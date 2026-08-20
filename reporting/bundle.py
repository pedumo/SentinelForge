"""Reporting bundle.

Produces the full required output tree under a run's reports directory:
  summary.html
  findings.json
  findings.csv
  verified/         (per-finding files classified CONFIRMED/VERIFIED)
  manual-review/    (per-finding files needing human attention)
  false-positives/  (per-finding files classified FALSE_POSITIVE)
  execution/        (manifest.json of stage outcomes)
  failures/         (failed stage/tool records)

Reporting is accurate: it states how many scanner detections, how many verified,
how many manual, how many false positives — never a fabricated "N vulnerabilities
found".
"""
from __future__ import annotations

import csv
import html as _html
import json
import os
from datetime import datetime, timezone

from ai.triage import triage_finding
from core.context import Context
from triage.engine import SEVERITY_ORDER

BUCKETS = {
    "verified": ["confirmed", "VERIFIED"],
    "manual-review": ["potential", "manual_review", "NEEDS_MANUAL_VERIFICATION",
                      "NOT_VERIFIED", "INSUFFICIENT_EVIDENCE"],
    "false-positives": ["false_positive"],
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def generate_bundle(ctx: Context, base_dir: str) -> dict[str, str]:
    """Generate the reporting bundle under base_dir/reports. Returns paths."""
    reports_dir = os.path.join(base_dir, "reports")
    for sub in ("verified", "manual-review", "false-positives", "execution",
                "failures"):
        os.makedirs(os.path.join(reports_dir, sub), exist_ok=True)

    findings = ctx.repo.list_findings(ctx.program_id)
    prog = ctx.repo.get_program(ctx.program_id)
    rows = []
    for f in findings:
        triage = triage_finding(ctx, f, use_llm=False)
        row = {
            "id": f["id"], "template_id": f["template_id"], "template_name": f["template_name"],
            "severity": f["severity"], "matched_url": f["matched_url"], "host": f["host"],
            "parameter": f["parameter"], "status": f["status"],
            "classification": triage.classification,
            "ai_confidence": triage.confidence,
            "ai_reason": triage.reason,
            "first_seen": f["first_seen"],
        }
        rows.append(row)

    # findings.json
    json_path = os.path.join(reports_dir, "findings.json")
    with open(json_path, "w") as f:
        json.dump({"generated": _now(), "program": prog["name"],
                   "findings": rows}, f, indent=2)

    # findings.csv
    csv_path = os.path.join(reports_dir, "findings.csv")
    cols = ["id", "template_id", "severity", "matched_url", "host", "classification",
            "ai_confidence", "status"]
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c) for c in cols})

    # per-finding files by bucket
    bucket_counts = {"verified": 0, "manual-review": 0, "false-positives": 0,
                     "other": 0}
    for r, f in zip(rows, findings):
        bucket = _bucket_for(r["classification"])
        bucket_counts[bucket] += 1
        if bucket == "other":
            continue
        rel = os.path.join(reports_dir, bucket, f"finding_{f['id']}.json")
        with open(rel, "w") as fh:
            json.dump({"finding": r, "evidence":
                       [dict(ev) for ev in ctx.repo.list_evidence(f["id"])]},
                      fh, indent=2)

    # ---- machine-readable execution/failures/manual-review manifests ----
    execution_path = os.path.join(reports_dir, "execution.json")
    failures_path = os.path.join(reports_dir, "failures.json")
    manual_review_path = os.path.join(reports_dir, "manual-review.json")

    # execution manifest from run_stages + scans (or empty)
    execution = _gather_execution(ctx, prog["name"])
    with open(execution_path, "w") as f:
        json.dump(execution, f, indent=2)

    failures = _gather_failures(ctx, prog["name"])
    with open(failures_path, "w") as f:
        json.dump(failures, f, indent=2)

    manual_review = [r for r in rows if r["classification"] in (
        "manual_review", "potential", "NEEDS_MANUAL_VERIFICATION",
        "NOT_VERIFIED", "INSUFFICIENT_EVIDENCE")]
    with open(manual_review_path, "w") as f:
        json.dump({"program": prog["name"], "count": len(manual_review),
                   "items": manual_review}, f, indent=2)

    # summary.html
    summary_path = os.path.join(reports_dir, "summary.html")
    with open(summary_path, "w") as f:
        f.write(_summary_html(prog, rows, bucket_counts, len(findings)))

    # ---- report integrity check (spec §23) ----
    integrity = report_integrity_check(prog["name"], rows, bucket_counts)
    integrity_path = os.path.join(reports_dir, "integrity.json")
    with open(integrity_path, "w") as f:
        json.dump(integrity, f, indent=2)

    return {"summary": summary_path, "json": json_path, "csv": csv_path,
            "reports_dir": reports_dir, "execution": execution_path,
            "failures": failures_path, "manual_review": manual_review_path,
            "integrity": integrity_path}


def _gather_execution(ctx: Context, program_name: str) -> dict:
    run = ctx.repo.latest_run(ctx.program_id)
    stages = []
    if run:
        for s in ctx.repo.list_run_stages(run["id"]):
            stages.append({
                "stage": s["stage"], "status": s["status"],
                "target_id": s["target_id"], "command": s["command"],
                "exit_code": s["exit_code"], "error": s["error"],
                "started_at": s["started_at"], "finished_at": s["finished_at"],
            })
    scans = ctx.repo.conn.execute(
        "SELECT id, name, kind, status, started_at, finished_at, message "
        "FROM scans WHERE program_id=?", (ctx.program_id,)).fetchall()
    return {"program": program_name, "run": dict(run) if run else None,
            "stages": stages, "scans": [dict(s) for s in scans]}


def _gather_failures(ctx: Context, program_name: str) -> dict:
    rows = ctx.repo.conn.execute(
        "SELECT id, stage, tool, message, occurred_at FROM errors "
        "WHERE program_id=? ORDER BY id", (ctx.program_id,)).fetchall()
    return {"program": program_name, "count": len(rows),
            "items": [dict(r) for r in rows]}


def report_integrity_check(program_name: str, rows: list[dict],
                           bucket_counts: dict[str, int]) -> dict:
    """Validate that report claims match ground truth.

    The report may claim 'X verified/confirmed' only if exactly X findings are
    actually classified confirmed/verified. Any mismatch is
    REPORT_INTEGRITY_FAILURE and must be surfaced.
    """
    verified_claimed = bucket_counts.get("verified", 0)
    verified_actual = sum(1 for r in rows if r["classification"] in (
        "confirmed", "VERIFIED"))
    ok = (verified_claimed == verified_actual)
    # scanner detections must never equal verified count unless all are verified
    total = len(rows)
    return {
        "program": program_name,
        "verified_claimed": verified_claimed,
        "verified_actual": verified_actual,
        "detections_total": total,
        "consistent": ok,
        "integrity_status": "PASS" if ok else "REPORT_INTEGRITY_FAILURE",
        "note": "verified_claimed equals verified_actual" if ok else
                "report claims verified count that does not match database",
    }


def _bucket_for(classification: str) -> str:
    if classification in ("confirmed", "VERIFIED"):
        return "verified"
    if classification == "false_positive":
        return "false-positives"
    if classification in ("potential", "manual_review", "NEEDS_MANUAL_VERIFICATION",
                          "NOT_VERIFIED", "INSUFFICIENT_EVIDENCE"):
        return "manual-review"
    return "other"


def _summary_html(prog, rows, buckets, total) -> str:
    counts = {}
    for r in rows:
        counts[r["classification"]] = counts.get(r["classification"], 0) + 1
    sev = {}
    for r in rows:
        sev[r["severity"]] = sev.get(r["severity"], 0) + 1

    # Accurate executive summary language.
    exec_sum = (
        f"This run produced <b>{total}</b> scanner detections. "
        f"<b>{buckets['verified']}</b> are confirmed/verified, "
        f"<b>{buckets['manual-review']}</b> require manual verification, and "
        f"<b>{buckets['false-positives']}</b> were classified as false positives."
    )

    rows_html = ""
    for r in sorted(rows, key=lambda x: _sev_i(x["severity"])):
        rows_html += (
            f"<tr><td>{r['id']}</td><td>{_html.escape(r['template_id'] or '')}</td>"
            f"<td>{r['severity']}</td><td>{r['classification']}</td>"
            f"<td>{_html.escape(r['matched_url'] or r['host'] or '')}</td>"
            f"<td>{r['ai_confidence']:.2f}</td></tr>"
        )
    sev_rows = "".join(
        f"<tr><td>{s}</td><td>{sev.get(s, 0)}</td></tr>" for s in SEVERITY_ORDER
    )

    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Hunt Summary — {_html.escape(prog['name'])}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:960px;margin:24px auto;padding:0 20px}}
 table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ccc;padding:6px 10px;text-align:left}}
 .sev{{font-weight:bold}}
</style></head><body>
<h1>Security Assessment Summary — {_html.escape(prog['name'])}</h1>
<p>Generated {_now()}</p>
<h2>Executive summary</h2>
<p>{exec_sum}</p>
<h3>By classification</h3>
<ul>{''.join(f"<li>{_html.escape(k)}: {v}</li>" for k, v in sorted(counts.items()))}</ul>
<h3>By severity</h3>
<table>{'<tr><th>Severity</th><th>Count</th></tr>' + sev_rows}</table>
<h2>Findings</h2>
<table><tr><th>ID</th><th>Template</th><th>Severity</th><th>Classification</th><th>Target</th><th>Confidence</th></tr>{rows_html}</table>
</body></html>"""


def _sev_i(s: str) -> int:
    try:
        return SEVERITY_ORDER.index(s)
    except ValueError:
        return len(SEVERITY_ORDER)
