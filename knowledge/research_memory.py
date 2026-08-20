"""Durable memory of planned and completed research without storing secrets."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MemorySummary:
    hypothesis_id: int
    attempts: int
    positive: int
    negative: int
    inconclusive: int


class ResearchMemory:
    """Record outcomes as evidence-linked research history, not opaque model state."""

    def __init__(self, ctx):
        self.ctx = ctx

    def record(self, hypothesis_id: int, attempt_type: str, outcome: str, *,
               candidate_id: int | None = None, operation_id: int | None = None,
               notes: str | None = None, evidence_id: int | None = None) -> int:
        return self.ctx.repo.add_research_attempt(
            self.ctx.program_id, attempt_type, outcome, hypothesis_id=hypothesis_id,
            candidate_id=candidate_id, operation_id=operation_id, notes=notes,
            evidence_id=evidence_id,
        )

    def summarize(self, hypothesis_id: int) -> MemorySummary:
        rows = self.ctx.repo.list_research_attempts(hypothesis_id)
        outcomes = [r["outcome"] for r in rows]
        return MemorySummary(
            hypothesis_id=hypothesis_id, attempts=len(rows), positive=outcomes.count("positive"),
            negative=outcomes.count("negative"), inconclusive=outcomes.count("inconclusive"),
        )
