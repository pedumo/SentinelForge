"""Bounty payout modeling: coarse tiers, custom tier maps, and freshness decay.

The payout model is deliberately simple and honest: expected payout per
finding is a weighted sum over severities using operator-supplied tier maps
(or a coarse tier by default) and heuristic severity priors. The priors are
calibration targets for the v2 learning layer — nothing here is authoritative.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

# Coarse tiers cover programs without an operator-maintained payout table.
DEFAULT_TIERS: dict[str, dict[str, float]] = {
    "premium": {"critical": 5000.0, "high": 2000.0, "medium": 500.0, "low": 100.0},
    "standard": {"critical": 2500.0, "high": 1000.0, "medium": 300.0, "low": 50.0},
    "community": {"critical": 1000.0, "high": 500.0, "medium": 150.0, "low": 25.0},
}

SEVERITIES = ("critical", "high", "medium", "low")

# Prior distribution of a confirmed finding's severity; the learning layer
# recalibrates these from real outcomes over time.
DEFAULT_SEVERITY_PRIORS: dict[str, float] = {
    "critical": 0.05, "high": 0.20, "medium": 0.40, "low": 0.35,
}


def payout_tiers_for(tier_name: str) -> dict[str, float]:
    """Return a coarse tier map (falls back to standard for unknown names)."""
    return DEFAULT_TIERS.get((tier_name or "").lower(), DEFAULT_TIERS["standard"])


def parse_payout_json(raw: str | None) -> dict[str, float]:
    """Parse a custom payout map like {"critical": 5000, "high": 2000, ...}.

    Invalid or non-numeric severities are dropped; an unusable input returns {}.
    """
    if not raw or not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    if not isinstance(obj, dict):
        return {}
    out: dict[str, float] = {}
    for sev in SEVERITIES:
        val = obj.get(sev)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
            out[sev] = float(val)
    return out


def expected_payout(tiers: dict[str, float],
                    priors: dict[str, float] | None = None) -> float:
    """Expected payout for one finding under the given tier map and priors."""
    p = dict(priors or DEFAULT_SEVERITY_PRIORS)
    total = sum(
        p.get(sev, 0.0) * tiers.get(sev, 0.0) for sev in SEVERITIES
    )
    return round(total, 2)


def decay_multiplier(payout_synced_at: str | None, decay_weeks: float = 16.0,
                     now: str | None = None) -> float:
    """Freshness decay for a stale payout model, in [0.5, 1.0].

    A freshly-synced model (within a 7-day grace period) scores 1.0; the
    multiplier then decays linearly until it floors at 0.5 after
    `decay_weeks`, nudging the operator to re-confirm the payout table.
    """
    if not payout_synced_at:
        return 0.5
    try:
        then = datetime.fromisoformat(payout_synced_at)
        ref = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
        if then.tzinfo is None:
            then = then.replace(tzinfo=timezone.utc)
        days = max(0.0, (ref - then).total_seconds() / 86400.0)
    except (TypeError, ValueError):
        return 0.5
    weeks = max(0.0, decay_weeks)
    if weeks <= 0 or days <= 7.0:
        return 1.0
    elapsed = max(0.0, (days - 7.0) / 7.0)
    return round(max(0.5, min(1.0, 1.0 - 0.5 * elapsed / weeks)), 3)