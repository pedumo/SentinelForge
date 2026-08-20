"""Explainable prioritization for research effort, never severity assignment."""
from __future__ import annotations

from dataclasses import dataclass

_CATEGORY_CHAIN_BONUS = {
    "authorization": 0.08,
    "authentication": 0.07,
    "business_logic": 0.10,
    "api": 0.06,
    "cloud": 0.04,
    "injection": 0.02,
}


@dataclass(frozen=True)
class PriorityScore:
    priority: float
    likelihood: float
    impact: float
    confidence: float
    exposure: float
    chain_bonus: float
    explanation: str


def score_research_item(*, likelihood: float, impact: float, confidence: float,
                        exposure: float = 0.5, category: str = "") -> PriorityScore:
    """Return a transparent score in [0, 1].

    Impact is intentionally weighted above likelihood so scarce researcher time
    favors credible high-impact authorization and workflow surfaces over large
    numbers of low-value static endpoints.
    """
    l = _bound(likelihood)
    i = _bound(impact)
    c = _bound(confidence)
    e = _bound(exposure)
    bonus = _CATEGORY_CHAIN_BONUS.get(category, 0.0) * min(l, c)
    priority = _bound(0.30 * l + 0.38 * i + 0.22 * c + 0.10 * e + bonus)
    return PriorityScore(
        priority=round(priority, 3), likelihood=round(l, 3), impact=round(i, 3),
        confidence=round(c, 3), exposure=round(e, 3), chain_bonus=round(bonus, 3),
        explanation=(f"likelihood={l:.2f}; impact={i:.2f}; confidence={c:.2f}; "
                     f"exposure={e:.2f}; chain_bonus={bonus:.2f}"),
    )


def _bound(value: float) -> float:
    try:
        return max(0.0, min(float(value), 1.0))
    except (TypeError, ValueError):
        return 0.0
