"""Triage state machine.

Scanner results are NEVER auto-verified. A finding starts at 'new'. It moves to
'duplicate' only when a matching confirmed finding already exists; every other
transition is an explicit operator decision. The set of legal transitions is
enforced here.
"""
from __future__ import annotations

STATUSES = {
    "new", "duplicate", "confirmed", "false_positive",
    "needs_review", "accepted_risk", "reported", "resolved",
}

# Legal transitions from -> set(to)
_TRANSITIONS = {
    "new": {"duplicate", "confirmed", "false_positive", "needs_review",
            "accepted_risk", "reported"},
    "duplicate": {"confirmed", "false_positive", "needs_review", "resolved",
                  "accepted_risk"},
    "needs_review": {"confirmed", "false_positive", "duplicate", "accepted_risk",
                     "reported"},
    "confirmed": {"reported", "resolved", "false_positive", "accepted_risk"},
    "false_positive": {"needs_review", "resolved", "confirmed"},
    "accepted_risk": {"needs_review", "resolved", "confirmed"},
    "reported": {"resolved", "confirmed", "needs_review"},
    "resolved": {"confirmed", "needs_review"},
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational", "unknown"]


def validate_status(status: str) -> bool:
    return status in STATUSES


def can_transition(old: str, new: str) -> bool:
    if old not in _TRANSITIONS:
        return False
    if new not in STATUSES:
        return False
    return new in _TRANSITIONS[old]


def mark(ctx, finding_id: int, new_status: str) -> str:
    """Set a finding's status through the state machine."""
    if new_status not in STATUSES:
        raise ValueError(f"invalid status {new_status!r}")
    row = ctx.repo.conn.execute(
        "SELECT status FROM findings WHERE id=?", (finding_id,)
    ).fetchone()
    if not row:
        raise ValueError(f"no finding id {finding_id}")
    old = row["status"]
    if old == new_status:
        return new_status
    if not can_transition(old, new_status):
        raise ValueError(f"illegal transition {old} -> {new_status}")
    ctx.repo.set_finding_status(finding_id, new_status)
    ctx.logger.info("triage_update", finding_id=finding_id, old=old, new=new_status)
    return new_status
