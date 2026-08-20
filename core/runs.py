"""Run manager: target queue lifecycle, batch mode, bounded concurrency,
run-id isolation, and idempotency.

Target states (queue): DISCOVERED, VALIDATED, RESOLVED, HTTP_PROBED, CRAWLED,
SCANNED, TRIAGED, VERIFIED, REPORTED, FAILED, SKIPPED.

Batch processing:
  - Each batch target is validated against scope independently. Out-of-scope /
    unknown targets are marked SKIPPED/BLOCKED with a recorded reason and do not
    stop the rest of the batch.
  - A bounded ThreadPoolExecutor runs targets concurrently (--workers), each
    target with its own SQLite connection (WAL-safe).
  - Results are isolated under runs/<run-id>/<target>/.
  - Idempotency: --new-run creates a fresh run; --recheck ignores stage
    checkpoints; --resume reuses the latest run.
"""
from __future__ import annotations

import concurrent.futures
import os
import secrets
from datetime import datetime, timezone

from core.manifest import ExecutionManifest
from scope.engine import IN_SCOPE

# Target queue states
ST_DISCOVERED = "DISCOVERED"
ST_VALIDATED = "VALIDATED"
ST_RESOLVED = "RESOLVED"
ST_HTTP_PROBED = "HTTP_PROBED"
ST_CRAWLED = "CRAWLED"
ST_SCANNED = "SCANNED"
ST_TRIAGED = "TRIAGED"
ST_VERIFIED = "VERIFIED"
ST_REPORTED = "REPORTED"
ST_FAILED = "FAILED"
ST_SKIPPED = "SKIPPED"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def new_run_key() -> str:
    return f"run-{_now()}-{secrets.token_hex(3)}"


def make_run_dir(base: str, run_key: str) -> str:
    d = os.path.join(base, run_key)
    os.makedirs(os.path.join(d, "execution"), exist_ok=True)
    os.makedirs(os.path.join(d, "failures"), exist_ok=True)
    return d


class BatchRunner:
    def __init__(self, repo, run_key: str | None = None, mode: str = "batch"):
        self.repo = repo
        self.run_key = run_key or new_run_key()
        self.mode = mode

    def process(self, scope_cfg, targets: list[str], program_id: int,
                app_factory, workers: int = 1, allow_active: bool = False,
                dry_run: bool = False, base_dir: str = ".", max_targets: int | None = None,
                recheck: bool = False, logger=None) -> dict:
        """Process a batch of targets with bounded concurrency.

        app_factory(target, program_id) -> Context (new program/context per target).
        """
        run_dir = make_run_dir(base_dir, self.run_key)
        manifest = ExecutionManifest(run_dir)
        run_id = self.repo.create_run(program_id, self.run_key, self.mode, targets)
        engine = scope_cfg_rules_engine(scope_cfg)

        # Enqueue + scope-validate all targets up front (independent validation).
        queued = []
        for raw in targets:
            target = raw.strip()
            if not target:
                continue
            if max_targets and len(queued) >= max_targets:
                break
            status, reason = engine.decide(target)
            tid = self.repo.enqueue_target(
                program_id, target, "domain", run_id, scope_status=status,
                scope_reason=reason)
            queued.append((tid, target, status, reason))

        accepted = [q for q in queued if q[2] == IN_SCOPE]
        rejected = [q for q in queued if q[2] != IN_SCOPE]
        for tid, target, status, reason in rejected:
            self.repo.set_target_state(tid, ST_SKIPPED)
            manifest.record("scope", "BLOCKED", target=target, error=reason)
            if logger:
                logger.warn("target_blocked", target=target, reason=reason)

        results = {}
        if accepted and not dry_run:
            worker = min(max(workers, 1), 64)
            with concurrent.futures.ThreadPoolExecutor(max_workers=worker) as ex:
                fut_map = {
                    ex.submit(self._process_one, app_factory, tid, target,
                              run_id, run_dir, manifest, allow_active,
                              recheck, logger): (tid, target)
                    for tid, target, _, _ in accepted
                }
                for fut in concurrent.futures.as_completed(fut_map):
                    tid, target = fut_map[fut]
                    try:
                        results[target] = fut.result()
                    except Exception as e:  # noqa: BLE001
                        results[target] = {"status": ST_FAILED, "error": str(e)}
                        self.repo.set_target_state(tid, ST_FAILED)
                        if logger:
                            logger.error("target_failed", target=target, error=str(e))
        elif dry_run:
            for tid, target, _, _ in accepted:
                results[target] = {"status": "dry_run"}
                manifest.record("target", "STARTED", target=target)

        self.repo.complete_run(run_id, "COMPLETED")
        manifest.record("batch", "COMPLETED", target=None)
        return {"run_key": self.run_key, "run_dir": run_dir, "results": results,
                "accepted": len(accepted), "rejected": len(rejected),
                "manifest_counts": manifest.counts()}

    def _process_one(self, app_factory, tid, target, run_id, run_dir, manifest,
                     allow_active, recheck, logger):
        ctx = app_factory(target)
        # Use the per-thread context repo for target-state writes (the shared
        # self.repo connection is main-thread only and must not be touched from
        # worker threads concurrently).
        ctx.repo.set_target_state(tid, ST_VALIDATED)
        manifest.record("target", "STARTED", target=target)

        from core.stages import build_stages, PASSIVE_STAGES, ACTIVE_STAGES
        pipeline = build_stages(ctx)
        # passive first, then active if authorized
        order = list(PASSIVE_STAGES)
        if allow_active:
            order += list(ACTIVE_STAGES)
        order += ["triage"]

        try:
            for stage in order:
                if recheck:
                    ctx.repo.clear_checkpoint(ctx.program_id, stage)
                try:
                    outcome = pipeline.run(ctx, [stage])[stage]
                except Exception as e:  # noqa: BLE001
                    outcome = f"failed:{e}"
                    manifest.record(stage, "FAILED", target=target, error=str(e))
                    self._transition(ctx, tid, stage, success=False)
                    continue
                manifest.record(stage, "COMPLETED" if not outcome.startswith("failed")
                                else "FAILED", target=target)
                if outcome.startswith("failed"):
                    self._transition(ctx, tid, stage, success=False)
                else:
                    self._transition(ctx, tid, stage, success=True)
            # target-level final state
            self._transition(ctx, tid, "target", success=True)
            ctx.logger.close()
            ctx.conn.close()
            return {"status": "completed", "stages": order}
        except Exception as e:  # noqa: BLE001
            ctx.repo.set_target_state(tid, ST_FAILED)
            manifest.record("target", "FAILED", target=target, error=str(e))
            ctx.logger.close()
            ctx.conn.close()
            return {"status": ST_FAILED, "error": str(e)}

    def _transition(self, ctx, tid, stage, success: bool):
        # Map stage completion to the queue state. Uses the per-thread repo.
        mapping = {
            "recon": ST_RESOLVED, "dns": ST_RESOLVED, "http": ST_HTTP_PROBED,
            "urls": ST_CRAWLED, "classify": ST_CRAWLED, "params": ST_CRAWLED,
            "tech": ST_HTTP_PROBED, "wellknown": ST_HTTP_PROBED,
            "js": ST_CRAWLED, "api": ST_CRAWLED, "candidates": ST_CRAWLED,
            "ports": ST_SCANNED, "scan": ST_SCANNED, "verify": ST_VERIFIED,
            "triage": ST_TRIAGED, "target": ST_REPORTED,
        }
        state = mapping.get(stage, ST_DISCOVERED)
        if not success:
            state = ST_FAILED
        ctx.repo.set_target_state(tid, state)


def scope_cfg_rules_engine(scope_cfg):
    from scope.loader import engine_from_scope
    return engine_from_scope(scope_cfg)
