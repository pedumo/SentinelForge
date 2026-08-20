"""Per-target context factory for batch mode.

Each batch target becomes its own program, and the global scope config is applied
so that only that target's include rule(s) plus all global exclusions govern it.
This guarantees per-target isolation and consistent scope enforcement.
"""
from __future__ import annotations

from database.connection import connect
from database.schema import apply_schema
from database.repository import Repository
from logs.logger import HuntLogger
from tools.discovery import discover_tools
from core.context import Context
from scope.engine import ScopeEngine


def apply_scope_to_program(repo: Repository, program_id: int, scope_cfg, target: str) -> None:
    """Seed a target program's scope rules from the global scope config.

    Adds: (a) every global exclusion, and (b) every global include rule that
    actually covers `target`. This keeps the target authorized while enforcing
    all global exclusions for its own program.
    """
    # classify target against global config
    global_engine = ScopeEngine(scope_cfg.program_name, scope_cfg.rules)
    target_ok = global_engine.is_in_scope(target)
    for rule in scope_cfg.rules:
        if rule["excluded"]:
            repo.add_scope_rule(program_id, rule["rule_type"], rule["pattern"],
                                excluded=True, note="global exclusion")
        elif target_ok:
            # only add includes that cover this target
            if _rule_covers(rule, target):
                repo.add_scope_rule(program_id, rule["rule_type"], rule["pattern"],
                                    excluded=False, note="target include")


def _rule_covers(rule: dict, target: str) -> bool:
    e = ScopeEngine(0, [rule])
    return e.is_in_scope(target)


def build_target_context(config, scope_cfg, target: str, allow_active: bool = False,
                         dry_run: bool = False) -> Context:
    """Build an isolated Context for a single batch target."""
    conn = connect(config.db_path)
    apply_schema(conn)
    repo = Repository(conn)
    logger = HuntLogger(json_path=config.log_json_file, level=config.log_level,
                        redact_secrets=config.redact_secrets)
    pid = repo.get_or_create_program(target, root_domain=target,
                                     description="batch target")
    repo.set_active_authorization(pid, scope_cfg.authorized)
    # clear existing scope rules for this program to avoid stale duplicates
    for r in repo.list_scope_rules(pid):
        repo.delete_scope_rule(r["id"])
    apply_scope_to_program(repo, pid, scope_cfg, target)

    tools = discover_tools(enabled=config.tools_enabled,
                           path_prefix=config.tool_path_prefix, logger=logger)
    ctx = Context(config=config, logger=logger, repo=repo, tools=tools,
                  program_id=pid, program_name=target,
                  allow_active=allow_active, dry_run=dry_run)
    ctx.conn = conn
    return ctx
