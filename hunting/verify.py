"""Active verification orchestrator.

Runs the vulnerability engines over open candidates with a bounded worker
pool. Probes are recorded by the engine client (single shared connection,
WAL + busy_timeout — safe for concurrent workers); findings + evidence are
persisted here on the main thread.

Resume semantics: a candidate whose engine state is 'done' is skipped; on
crash/rerun the remaining candidates continue from where they stopped.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.context import Context
from hunting.engines.base import BaseEngine, Verdict, FALSE_POSITIVE, \
    NEEDS_REVIEW
from hunting.engines.sqli import SQLiEngine
from hunting.engines.xss import XSSEngine
from hunting.engines.ssrf import SSRFEngine
from hunting.engines.lfi import LFIEngine
from hunting.engines.redirect import RedirectEngine
from hunting.engines.cors import CORSEngine
from hunting.engines.idor import IDOREngine
from hunting.engines.misconfig import MisconfigEngine
from scanning.gate import require_active

_ENGINES = {
    "sqli": SQLiEngine,
    "xss": XSSEngine,
    "ssrf": SSRFEngine,
    "lfi": LFIEngine,
    "open_redirect": RedirectEngine,
    "cors": CORSEngine,
    "idor": IDOREngine,
    "misconfig": MisconfigEngine,
}


def verify_stage(ctx: Context) -> str:
    from hunting.hermetic import hermetic, skip_reason
    if hermetic(ctx, "verify"):
        return skip_reason(ctx, "verify")
    if ctx.dry_run:
        ctx.logger.info("dry_run", stage="verify")
        return "dry_run"
    try:
        require_active(ctx, ctx.program_name)
    except Exception as exc:  # noqa: BLE001
        ctx.logger.error("active_testing_denied", detail=str(exc))
        return "verify_skipped:not_authorized"

    enabled = _enabled_engines(ctx)
    if not enabled:
        ctx.logger.info("verify_none_enabled")
        return "verify_skipped:no_engines"

    engine_objs = []
    for name in enabled:
        eng = _ENGINES[name](ctx)
        if hasattr(eng, "start"):
            eng.start()
        engine_objs.append(eng)

    findings = 0
    reviews = 0
    fps = 0
    executed = 0
    try:
        with ThreadPoolExecutor(max_workers=_workers(ctx)) as pool:
            futures = []
            for eng in engine_objs:
                for cand in eng.candidates():
                    if eng.state_done(cand):
                        continue
                    futures.append(pool.submit(_run_one, ctx, eng, cand))
            for fut in as_completed(futures):
                try:
                    job = fut.result()
                except Exception as exc:  # noqa: BLE001
                    ctx.logger.error("verify_worker_error", detail=str(exc))
                    continue
                executed += 1
                verdict: Verdict = job["verdict"]
                eng: BaseEngine = job["engine"]
                ctx.repo.set_candidate_status(job["cand_id"], verdict.outcome)
                if verdict.verified:
                    findings += _persist_finding(ctx, job["cand_id"], eng, verdict)
                    eng.learn(job["cand"], "verified", 0.0)
                elif verdict.outcome == NEEDS_REVIEW:
                    reviews += 1
                    eng.learn(job["cand"], "anomaly", 0.3)
                elif verdict.outcome == FALSE_POSITIVE:
                    fps += 1
                    eng.learn(job["cand"], "false_positive", -0.6)
                eng.mark_state(job["cand"], "done",
                               {"outcome": verdict.outcome,
                                "confidence": verdict.confidence})
    finally:
        for eng in engine_objs:
            if hasattr(eng, "stop"):
                eng.stop()

    ctx.logger.info("verify_done", program=ctx.program_name, executed=executed,
                    findings=findings, reviews=reviews, fps=fps)
    return f"verify_complete:{executed}:{findings}:{reviews}:{fps}"


def _run_one(ctx: Context, eng: BaseEngine, cand) -> dict:
    try:
        verdict = eng.run(cand)
    except Exception as exc:  # noqa: BLE001
        verdict = Verdict(NEEDS_REVIEW, 0.1, [f"engine error: {exc}"])
    return {"engine": eng, "cand": cand, "cand_id": cand["id"],
            "verdict": verdict}


def _persist_finding(ctx: Context, cand_id: int, eng: BaseEngine,
                     verdict: Verdict) -> int:
    """Persist the finding + evidence rows, then let the existing conservative
    verification engine confirm it (structured metadata, source verify_engine)."""
    from urllib.parse import urlsplit
    from verification.engine import verify_finding

    cand = ctx.repo.conn.execute(
        "SELECT * FROM candidates WHERE id=?", (cand_id,)).fetchone()
    if not cand:
        return 0
    target = cand["target"]
    host = ""
    try:
        host = (urlsplit(target if "://" in target else "https://" + target).hostname or "")
    except ValueError:
        pass
    fingerprint = f"verify:{eng.name}:{cand_id}"

    evidence_id = verdict.evidence_id
    if evidence_id is None:
        probe = ctx.repo.conn.execute(
            "SELECT id FROM probes WHERE candidate_id=? ORDER BY id LIMIT 1",
            (cand_id,)).fetchone()
        if probe:
            evidence_id = probe["id"]

    raw_json = json.dumps({
        "vuln_class": eng.name,
        "reasons": verdict.reasons,
        "severity": verdict.severity,
        "evidence_id": evidence_id,
        "verification": {"verified": True, "method": f"verify_engine:{eng.name}",
                         "evidence_id": evidence_id},
    })

    finding_id = ctx.repo.insert_finding(
        ctx.program_id, fingerprint,
        severity=verdict.severity,
        matched_url=target,
        host=host,
        endpoint=cand["endpoint"],
        parameter=cand["parameter"],
        finding_type=eng.name,
        raw_json=raw_json,
        source="verify_engine",
        status="new",
        references_json=json.dumps(verdict.references),
    )
    for probe in ctx.repo.list_probes(cand_id):
        ctx.repo.add_evidence(
            finding_id, kind="response",
            content=(probe["body_excerpt"] or probe["payload"] or "")[:2000],
            status_code=probe["status_code"],
            headers_json=probe["headers_json"],
            source=f"verify_engine:{eng.name}",
        )
    try:
        finding = ctx.repo.conn.execute(
            "SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if finding:
            result = verify_finding(ctx, finding)
            ctx.repo.set_finding_status(finding_id, result.outcome)
    except Exception as exc:  # noqa: BLE001
        ctx.logger.warn("verification_engine_error", detail=str(exc))
    return 1


def _enabled_engines(ctx: Context) -> list[str]:
    return [name for name in _ENGINES
            if ctx.config.engines.get(name, {}).get("enabled", True)]


def _workers(ctx: Context) -> int:
    return max(1, min(int(ctx.config.client.get("max_workers", 4)), 16))