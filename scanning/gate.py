"""Active-testing authorization gate.

Every active stage must pass through require_active() before issuing traffic.
This enforces, in order:
  1. the operator supplied --allow-active,
  2. the program record has active_testing_authorized=1,
  3. the specific target is IN_SCOPE (not unknown, not out of scope).
"""
from __future__ import annotations

from core.context import Context
from scope.engine import IN_SCOPE


class ActiveDenied(Exception):
    def __init__(self, target: str, reason: str):
        self.target = target
        self.reason = reason
        super().__init__(f"active testing denied for {target}: {reason}")


def require_active(ctx: Context, target: str, require_asset_promotion: bool = False) -> None:
    if not ctx.allow_active:
        raise ActiveDenied(target, "no --allow-active flag")
    prog = ctx.repo.get_program(ctx.program_id)
    if not prog or not prog["active_testing_authorized"]:
        raise ActiveDenied(target, "program active_testing_authorized is not set")
    engine = ctx.ensure_engine()
    cls = engine.classify(target)
    if cls != IN_SCOPE:
        raise ActiveDenied(target, f"target is {cls}")
    ctx.logger.info("active_gate_passed", target=target, program=ctx.program_name)
