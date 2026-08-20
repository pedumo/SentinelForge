"""Cross-program portfolio ranking (v2 Layer 1 portfolio allocator).

Scores every registered program with the EV/hour model and orders them for
research-time allocation. Scoring snapshots are persisted (versioned audit
trail) and one portfolio event is appended so `hunt events` reflects the run.
"""
from __future__ import annotations

from typing import Any

from valuation.program_scorer import ProgramScore, score_program


def rank_programs(repo, valuation_cfg: dict[str, Any] | None = None,
                  *, persist: bool = True, emit_event=None,
                  min_ev_per_hour: float | None = None) -> list[ProgramScore]:
    """Rank all programs by expected value per research hour.

    `emit_event` is an optional callable(ctx, ...) sink used by the CLI to
    append an audit event without importing the context layer here.
    """
    valuation_cfg = valuation_cfg or {}
    scores: list[ProgramScore] = []
    for program in repo.list_programs():
        score = score_program(repo, valuation_cfg, program["id"])
        if min_ev_per_hour is not None and score.ev_per_hour < min_ev_per_hour:
            continue
        scores.append(score)
        if persist:
            repo.insert_program_score(
                program["id"], ev_per_hour=score.ev_per_hour,
                finding_rate=score.finding_rate,
                acceptance_rate=score.acceptance_rate,
                expected_payout=score.expected_payout,
                confidence=score.confidence,
                score_json=score.to_dict(), source=score.source,
            )
    scores.sort(key=lambda s: s.ev_per_hour, reverse=True)
    if emit_event is not None:
        emit_event(kind="portfolio_scored", ref_type="portfolio", ref_id=None,
                   data={"scored": len(scores), "top": scores[0].program_name
                         if scores else None})
    return scores