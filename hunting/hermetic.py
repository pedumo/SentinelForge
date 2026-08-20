"""Hermetic-mode guard for network stages.

The integration tests exercise pipeline mechanics with stub tools. The hunting
stages (wellknown/js/api/verify) make real in-scope HTTP requests, which would
leak onto the public network inside a test sandbox. When HUNT_HERMETIC=1
(exported by the test suite), these stages log a skip and return immediately —
the stages themselves are covered by the fixture-server tests instead.
"""
from __future__ import annotations

import os


def hermetic(ctx, stage: str) -> bool:
    return os.environ.get("HUNT_HERMETIC") == "1"


def skip_reason(ctx, stage: str) -> str:
    ctx.logger.info("stage_skipped_hermetic", stage=stage)
    return f"{stage}_skipped:hermetic"