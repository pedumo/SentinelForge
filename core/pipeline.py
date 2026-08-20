"""Stage orchestrator with persistent, resumable checkpoints.

Checkpoint contract:
  - A stage is *skipped* if its checkpoint is {"status": "done"}.
  - A stage runs if the checkpoint is absent or not "done".
  - On success the stage sets {"status": "done"}.
  - On failure it records the error and leaves the checkpoint absent/unset so a
    later `hunt resume` re-runs it. Because all repository writes are idempotent,
    re-running a partially-finished stage is safe and cheap.
"""
from __future__ import annotations

import traceback
from typing import Callable

from core.context import Context

STAGE_ORDER = ["recon", "dns", "http", "urls", "classify", "params",
               "tech", "ports", "scan", "triage"]


def _skip_or_run(ctx: Context, stage: str) -> bool:
    """Return True if the stage should run, False if it's already done."""
    cp = ctx.repo.get_checkpoint(ctx.program_id, stage)
    if cp and cp.get("status") == "done":
        ctx.logger.info("stage_skipped", program=ctx.program_name, stage=stage,
                        reason="checkpoint_done")
        return False
    return True


def mark_done(ctx: Context, stage: str) -> None:
    ctx.repo.set_checkpoint(ctx.program_id, stage, {"status": "done"})


def run_stage(ctx: Context, stage: str, stage_func: Callable[[Context], str]) -> str:
    """Run a single stage with checkpointing and error capture."""
    if not _skip_or_run(ctx, stage):
        return "skipped"
    ctx.logger.info("stage_start", program=ctx.program_name, stage=stage)
    try:
        from core.events import emit
        emit(ctx, "stage_start", actor="pipeline", ref_type="stage", ref_id=None,
             data={"stage": stage})
        result = stage_func(ctx)
        mark_done(ctx, stage)
        ctx.logger.info("stage_done", program=ctx.program_name, stage=stage,
                        result=result)
        emit(ctx, "stage_done", actor="pipeline", ref_type="stage", ref_id=None,
             data={"stage": stage, "result": result})
        return result
    except Exception as e:  # noqa: BLE001
        ctx.repo.log_error(ctx.program_id, stage, None, str(e),
                           traceback.format_exc())
        ctx.logger.error("stage_failed", program=ctx.program_name, stage=stage,
                         error=str(e))
        try:
            from core.events import emit
            emit(ctx, "stage_failed", actor="pipeline", ref_type="stage", ref_id=None,
                 data={"stage": stage, "error": str(e)})
        except Exception:  # noqa: BLE001
            pass
        raise


class Pipeline:
    def __init__(self, stages: dict[str, Callable[[Context], str]]):
        self.stages = stages

    def run(self, ctx: Context, names: list[str]) -> dict[str, str]:
        results: dict[str, str] = {}
        for name in names:
            if name not in self.stages:
                results[name] = "no_such_stage"
                ctx.logger.warn("stage_unknown", stage=name)
                continue
            if self.stages[name] is None:
                # stage disabled because tool missing
                results[name] = "disabled"
                continue
            results[name] = run_stage(ctx, name, self.stages[name])
        return results

    def enabled(self, ctx: Context, names: list[str]) -> list[str]:
        return [n for n in names if self.stages.get(n) is not None]
