"""Triage stage: summarize finding statuses (analytical, no network I/O)."""
from __future__ import annotations

from core.context import Context


def triage_stage(ctx: Context) -> str:
    counts = ctx.repo.count_findings_by_status(ctx.program_id)
    # auto-mark obvious duplicates: same fingerprint means we already de-duped at
    # insert time, so nothing more to do here beyond reporting.
    ctx.logger.info("triage_summary", program=ctx.program_name, statuses=counts)
    return "triage_complete:" + ",".join(f"{k}={v}" for k, v in sorted(counts.items()))
