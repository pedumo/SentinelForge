"""Application bootstrap: build a Context for a program."""
from __future__ import annotations

from config.settings import Config, load_config
from database.connection import connect
from database.schema import apply_schema
from database.repository import Repository
from logs.logger import HuntLogger
from tools.discovery import discover_tools


def build_app(config_path: str | None = None, program_name: str | None = None,
              allow_active: bool = False, dry_run: bool = False, init: bool = False):
    """Load config, open DB (applying schema), discover tools, and return a Context.

    If `init` is True, configuration defaults are written and schema applied.
    """
    config = load_config(config_path)
    conn = connect(config.db_path)
    apply_schema(conn)
    repo = Repository(conn)
    logger = HuntLogger(json_path=config.log_json_file,
                        level=config.log_level,
                        redact_secrets=config.redact_secrets)

    if program_name:
        prog = repo.get_program(name=program_name)
        if not prog:
            raise ValueError(
                f"no program named {program_name!r}. Add it with: hunt target add"
            )
        program_id = prog["id"]
    else:
        program_id = None

    tools = discover_tools(enabled=config.tools_enabled,
                           path_prefix=config.tool_path_prefix,
                           logger=logger)

    from core.context import Context
    ctx = Context(
        config=config, logger=logger, repo=repo, tools=tools,
        program_id=program_id, program_name=program_name,
        allow_active=allow_active, dry_run=dry_run,
    )
    ctx.conn = conn
    return ctx
