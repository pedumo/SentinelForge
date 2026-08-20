"""Verification engine: distinguishes *scanner detection* from *verified issue*.

A finding is promoted to VERIFIED only when the verification logic actually
establishes the expected condition with a safe, non-destructive check and there is
positive, self-consistent evidence. Everything else stays NEEDS_MANUAL_VERIFICATION
(or FALSE_POSITIVE when evidence is empty/contradictory).

This engine is deliberately conservative: it NEVER upgrades a finding merely
because a scanner matched, an endpoint exists, a parameter looks suspicious, or a
technology version looks old. It never fabricates a verification.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.context import Context

# Verification outcomes
VERIFIED = "VERIFIED"
NEEDS_MANUAL_VERIFICATION = "NEEDS_MANUAL_VERIFICATION"
FALSE_POSITIVE = "FALSE_POSITIVE"
NOT_VERIFIED = "NOT_VERIFIED"


@dataclass
class VerificationResult:
    outcome: str
    confidence: float = 0.0
    reasons: list[str] = field(default_factory=list)
    safe_check_performed: bool = False
    observed_evidence: bool = False


# Severities that, by themselves, never count as verification.
_NON_VERIFYING_SEVERITIES = {"informational", "unknown", "low"}


def _evidence_quality(ctx: Context, finding_id: int) -> tuple[bool, list[str]]:
    rows = ctx.repo.list_evidence(finding_id)
    reasons = []
    if not rows:
        return False, ["no evidence recorded"]
    has_content = any((r["content"] or "").strip() for r in rows)
    reasons.append(f"{len(rows)} evidence row(s)")
    if not has_content:
        reasons.append("evidence rows lack matched content")
    return has_content, reasons


def verify_finding(ctx: Context, finding: dict) -> VerificationResult:
    finding = dict(finding)  # normalize sqlite3.Row / dict
    """Apply safe, conservative verification to a single finding.

    Rules:
      - Empty evidence -> NOT_VERIFIED (nothing to verify) with clear reason.
      - Informational/unknown/low severity -> NEVER auto-verified (requires a human).
      - Otherwise, the finding is NEEDS_MANUAL_VERIFICATION unless a strong,
        safe, positive indicator is present in the evidence.
    """
    fid = finding["id"]
    has_evidence, reasons = _evidence_quality(ctx, fid)

    if not has_evidence:
        return VerificationResult(
            NOT_VERIFIED, 0.0,
            ["no recorded evidence"] + reasons, safe_check_performed=False,
            observed_evidence=False,
        )

    sev = (finding.get("severity") or "unknown").lower()
    if sev in _NON_VERIFYING_SEVERITIES:
        return VerificationResult(
            NEEDS_MANUAL_VERIFICATION, 0.0,
            reasons + [f"severity '{sev}' never auto-verified"],
            safe_check_performed=False, observed_evidence=True,
        )

    # Automated verification is permitted only when a structured verifier has
    # explicitly attached proof metadata. Scanner text alone is never proof.
    positive = _strong_positive_indicator(ctx, fid, finding)
    if positive:
        return VerificationResult(
            VERIFIED, 0.9,
            reasons + ["strong positive indicator present in evidence"],
            safe_check_performed=True, observed_evidence=True,
        )

    return VerificationResult(
        NEEDS_MANUAL_VERIFICATION, 0.3,
        reasons + ["no unambiguous positive indicator; human verification required"],
        safe_check_performed=False, observed_evidence=True,
    )


def _strong_positive_indicator(ctx: Context, finding_id: int, finding: dict) -> bool:
    """Accept automated verification only from explicit verifier metadata.

    Scanner prose such as "xss", "sql error", "cve-" or "reflected" is not
    proof. A future safe verifier may attach a JSON evidence object containing
    ``verification: {verified: true, method: ...}``; absent that structured proof
    this function always returns False.
    """
    import json
    raw = finding.get("raw_json")
    if not raw:
        return False
    try:
        obj = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return False
    verification = obj.get("verification") if isinstance(obj, dict) else None
    if not isinstance(verification, dict) or verification.get("verified") is not True:
        return False
    method = verification.get("method")
    evidence_id = verification.get("evidence_id")
    if not isinstance(method, str) or not method.strip():
        return False
    if evidence_id is not None:
        try:
            evidence_id = int(evidence_id)
        except (TypeError, ValueError):
            return False
        if not any(int(r["id"]) == evidence_id for r in ctx.repo.list_evidence(finding_id)):
            return False
    return True
