"""AI triage layer.

The AI must NOT invent vulnerabilities. Its job is to classify *existing evidence*.
It produces structured JSON per finding:

{
  "classification": "confirmed|potential|false_positive|manual_review",
  "severity": "info|low|medium|high|critical",
  "confidence": 0.0,
  "reason": "...",
  "recommended_manual_check": "...",
  "duplicate_of": null,
  "observed_fact": [...],     # things actually seen in evidence
  "inference": [...],         # interpretation (clearly labeled)
  "recommendation": [...]     # suggested action
}

If evidence is insufficient it MUST say INSUFFICIENT_EVIDENCE and never fabricate
a CVSS score or a vulnerability description.

Two backends:
  - heuristic (default): deterministic, evidence-anchored, no network.
  - llm: only used if an endpoint+key are configured; otherwise disabled.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from verification.engine import (_evidence_quality, _strong_positive_indicator,
                                 _NON_VERIFYING_SEVERITIES)

_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"


@dataclass
class AITriageResult:
    classification: str
    severity: str
    confidence: float
    reason: str
    recommended_manual_check: str
    duplicate_of: str | None = None
    observed_fact: list[str] = field(default_factory=list)
    inference: list[str] = field(default_factory=list)
    recommendation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "classification": self.classification,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "reason": self.reason,
            "recommended_manual_check": self.recommended_manual_check,
            "duplicate_of": self.duplicate_of,
            "observed_fact": self.observed_fact,
            "inference": self.inference,
            "recommendation": self.recommendation,
        }


def _severity_rank(sev: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2,
            "informational": 1, "info": 1, "unknown": 0}.get((sev or "").lower(), 0)


def heuristic_triage(ctx, finding: dict) -> AITriageResult:
    """Deterministic, evidence-anchored triage. Never invents anything."""
    finding = dict(finding)  # normalize sqlite3.Row / dict
    fid = finding["id"]
    sev = (finding.get("severity") or "unknown").lower()
    template = finding.get("template_id") or ""
    matched = finding.get("matched_url") or finding.get("host") or ""

    has_evidence, ev_reasons = _evidence_quality(ctx, fid)

    observed: list[str] = []
    if matched:
        observed.append(f"matched target: {matched}")
    if template:
        observed.append(f"template: {template}")
    observed.append(f"scanner severity label: {sev}")
    if has_evidence:
        observed.append(f"evidence present: {ev_reasons[0]}")
    else:
        observed.append("evidence absent")

    # --- insufficient evidence ---
    if not has_evidence:
        return AITriageResult(
            classification="manual_review",
            severity="info" if _severity_rank(sev) < 3 else sev,
            confidence=0.1,
            reason=_INSUFFICIENT,
            recommended_manual_check="Collect request/response evidence or manually "
                                     "reproduce the finding before any judgement.",
            observed_fact=observed,
            inference=["Cannot classify a finding with no recorded evidence."],
            recommendation=["Re-run the detection, or manually verify and attach evidence."],
        )

    # --- low / informational ---
    if sev in _NON_VERIFYING_SEVERITIES:
        return AITriageResult(
            classification="manual_review",
            severity="info" if sev in ("informational", "info", "unknown") else sev,
            confidence=0.4,
            reason="Evidence exists but severity is low/informational; not exploitable "
                   "by itself, may still be a policy or hardening item.",
            recommended_manual_check="Review whether the low-severity observation "
                                     "violates policy or leaks data.",
            observed_fact=observed,
            inference=["Low-severity detections are typically not directly exploitable."],
            recommendation=["Triage as low priority; optionally address in hardening."],
        )

    # --- strong positive indicator (evidence-anchored) ---
    if _strong_positive_indicator(ctx, fid, finding):
        rank = _severity_rank(sev)
        return AITriageResult(
            classification="confirmed" if rank >= 3 else "potential",
            severity=sev if rank >= 3 else "medium",
            confidence=0.8,
            reason="Evidence contains a strong, template-attributable positive "
                   "indicator consistent with the reported finding.",
            recommended_manual_check="Confirm the indicator manually in a safe "
                                     "environment before reporting.",
            observed_fact=observed + ["evidence contains positive indicator"],
            inference=["Evidence strongly supports the reported issue."],
            recommendation=["Proceed to human verification, then report if confirmed."],
        )

    # --- otherwise: potential / manual review ---
    return AITriageResult(
        classification="potential",
        severity=sev if _severity_rank(sev) >= 3 else "medium",
        confidence=0.4,
        reason="Scanner detection with evidence but no unambiguous positive indicator; "
               "cannot be confirmed automatically.",
        recommended_manual_check="Manually reproduce the finding and confirm the "
                                 "security condition before reporting.",
        observed_fact=observed,
        inference=["A scanner match is a signal, not proof, of a security issue."],
        recommendation=["Run the manual verification checklist for this finding type."],
    )


def llm_triage(ctx, finding: dict) -> AITriageResult | None:
    """Optional LLM backend. Returns None unless configured (never fabricates)."""
    ai_cfg = ctx.config.raw.get("ai", {})
    endpoint = ai_cfg.get("llm_endpoint")
    api_key = ai_cfg.get("api_key")
    if not endpoint or not api_key:
        return None
    # If configured, we still require valid, structured response; on any failure
    # we fall back to heuristic rather than inventing output.
    try:
        import urllib.request
        payload = json.dumps({
            "finding": {
                "template_id": finding.get("template_id"),
                "severity": finding.get("severity"),
                "matched_url": finding.get("matched_url"),
                "evidence": _evidence_excerpt(ctx, finding["id"]),
            }
        }).encode()
        req = urllib.request.Request(endpoint, data=payload, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Bearer {api_key}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
        return _parse_llm_response(data)
    except Exception:  # noqa: BLE001
        return None  # fall back to heuristic


def _evidence_excerpt(ctx, finding_id: int, limit: int = 600) -> str:
    rows = ctx.repo.list_evidence(finding_id)
    text = " ".join((r["content"] or "") for r in rows)
    return text[:limit]


def _parse_llm_response(data: dict) -> AITriageResult | None:
    """Strictly validate LLM output; reject malformed JSON without inventing."""
    try:
        return AITriageResult(
            classification=str(data["classification"]),
            severity=str(data["severity"]),
            confidence=float(data.get("confidence", 0.0)),
            reason=str(data.get("reason", "")),
            recommended_manual_check=str(data.get("recommended_manual_check", "")),
            duplicate_of=data.get("duplicate_of"),
            observed_fact=list(data.get("observed_fact", [])),
            inference=list(data.get("inference", [])),
            recommendation=list(data.get("recommendation", [])),
        )
    except (KeyError, TypeError, ValueError):
        return None


def triage_finding(ctx, finding: dict, use_llm: bool = False) -> AITriageResult:
    """Triage one finding. Uses LLM if requested and available, else heuristic."""
    if use_llm:
        res = llm_triage(ctx, finding)
        if res is not None:
            return res
    return heuristic_triage(ctx, finding)
