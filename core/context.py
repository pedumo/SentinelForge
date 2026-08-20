"""Shared context threaded through all pipeline stages."""
from __future__ import annotations

from config.settings import Config
from database.repository import Repository
from logs.logger import HuntLogger
from scope.engine import ScopeEngine
from tools.discovery import ToolInfo
from tools.runner import ToolRunner


class Context:
    def __init__(self, config: Config, logger: HuntLogger, repo: Repository,
                 tools: dict[str, ToolInfo], program_id: int,
                 program_name: str, allow_active: bool = False,
                 dry_run: bool = False):
        self.config = config
        self.logger = logger
        self.repo = repo
        self.tools = tools
        self.program_id = program_id
        self.program_name = program_name
        self.allow_active = allow_active
        self.dry_run = dry_run
        self.engine: ScopeEngine | None = None
        self.runner = ToolRunner(logger, timeout=config.timeouts["subprocess"],
                                 resolver=self._resolve_tool)
        self.output_dir = config.output_dir

    def _resolve_tool(self, name: str) -> str | None:
        t = self.tools.get(name)
        if t and t.found and t.path:
            return t.path
        return None

    def guard_dry_run(self, stage: str, argv: list[str]) -> bool:
        """If dry-run is enabled, log the argv that would run and return True
        (the caller should skip execution). Prints a human-readable line too."""
        if not self.dry_run:
            return False
        self.logger.info("dry_run", stage=stage, argv=" ".join(argv))
        print(f"  [dry-run] {stage}: {self._shell_quote(argv)}")
        return True

    @staticmethod
    def _shell_quote(argv: list[str]) -> str:
        import shlex
        return shlex.join(argv)

    def tool(self, name: str) -> ToolInfo | None:
        return self.tools.get(name)

    def has(self, name: str) -> bool:
        t = self.tools.get(name)
        return bool(t and t.found)

    def ensure_engine(self) -> ScopeEngine:
        if self.engine is None:
            from scope.engine import build_engine
            self.engine = build_engine(self.repo, self.program_id)
        return self.engine
