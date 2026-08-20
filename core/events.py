"""Append-only audit event bus for the v2 research loop.

Every decision the framework makes — stage execution, hypothesis scoring,
gate approvals, payout updates — is recorded here so `hunt explain` and
`hunt events` can reconstruct *why* something happened. Rows are never
updated or deleted by the framework; the repository exposes no write path
other than append.
"""
from __future__ import annotations

from typing import Any

from core.context import Context


def emit(ctx: Context, kind: str, *, actor: str = "system",
         ref_type: str | None = None, ref_id: int | None = None,
         program_id: int | None = None, data: dict | None = None) -> int:
    """Append one event. program_id defaults to the active context program."""
    pid = program_id if program_id is not None else ctx.program_id
    event_id = ctx.repo.append_event(
        kind, actor=actor, ref_type=ref_type, ref_id=ref_id,
        program_id=pid, data=data or {},
    )
    ctx.logger.info("event_appended", kind=kind, ref_type=ref_type,
                    ref_id=ref_id, program_id=pid, event_id=event_id)
    return event_id


def list_events(ctx: Context, *, kind: str | None = None,
                program_id: int | None = None, ref_type: str | None = None,
                limit: int = 100):
    """Return events newest-first with the same filters the repository supports."""
    return ctx.repo.list_events(kind=kind, program_id=program_id,
                                ref_type=ref_type, limit=limit)