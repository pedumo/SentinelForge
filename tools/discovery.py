"""Runtime tool discovery.

Scans PATH (plus an optional path prefix) for the external binaries the framework
uses, probes their version flag, and records capabilities. Missing tools do not
crash anything: their stages are simply disabled with a notice.

NOTE: version output and specific command-line flags for tools not present in this
development sandbox are UNVERIFIED here. `hunt verify` re-runs this on the real
Kali host to confirm.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field

from logs.logger import HuntLogger

from deps.registry import TOOL_REGISTRY


@dataclass
class ToolInfo:
    name: str
    path: str | None
    found: bool
    version: str | None
    capabilities: list[str] = field(default_factory=list)
    version_probe_ok: bool | None = None
    probe_error: str | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name, "path": self.path, "found": self.found,
            "version": self.version, "capabilities": self.capabilities,
            "version_probe_ok": self.version_probe_ok,
            "probe_error": self.probe_error,
        }


def _find_binary(name: str, path_prefix: str = "", strict_prefix: bool = False) -> str | None:
    candidates = []
    if path_prefix:
        candidates.append(os.path.join(path_prefix, name))
    if strict_prefix:
        # Tests/hermetic environments: never fall back to system locations.
        for candidate in candidates:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return os.path.abspath(candidate)
        return None
    # Go installs commonly land here even when the shell PATH was not updated.
    candidates.extend([
        os.path.expanduser(os.path.join("~/go/bin", name)),
        os.path.expanduser(os.path.join("~/.local/bin", name)),
    ])
    gopath = os.environ.get("GOBIN") or os.environ.get("GOPATH")
    if gopath:
        candidates.append(os.path.join(gopath if os.environ.get("GOBIN") else os.path.join(gopath, "bin"), name))
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.abspath(candidate)
    return shutil.which(name)


def _probe_version(binary: str, version_args: list[str]) -> tuple[str | None, bool, str | None]:
    if not version_args:
        return None, True, None
    try:
        r = subprocess.run(
            [binary, *version_args],
            capture_output=True, text=True, timeout=15,
        )
        out = (r.stdout or "").strip() or (r.stderr or "").strip()
        first = out.splitlines()[0][:200] if out else None
        if r.returncode != 0:
            return first, False, f"version probe exited with code {r.returncode}"
        if not out:
            return None, False, "version probe produced no output"
        return first, True, None
    except subprocess.TimeoutExpired as e:
        return None, False, "timeout"
    except Exception as e:  # noqa: BLE001
        return None, False, str(e)


def discover_tools(registry: dict[str, dict] | None = None,
                   enabled: list[str] | None = None,
                   path_prefix: str = "",
                   strict_prefix: bool = False,
                   logger: HuntLogger | None = None) -> dict[str, ToolInfo]:
    """Discover installed tools. Returns name -> ToolInfo.

    With `strict_prefix=True` only `path_prefix` is searched (hermetic tests);
    production keeps the system-wide fallback (PATH, ~/go/bin, GOBIN)."""
    registry = registry if registry is not None else TOOL_REGISTRY
    enabled = set(enabled) if enabled else set(registry)
    result: dict[str, ToolInfo] = {}
    for name, meta in registry.items():
        if name not in enabled:
            result[name] = ToolInfo(name, None, False, None, [], None, "disabled")
            continue
        binary = _find_binary(name, path_prefix, strict_prefix)
        if not binary:
            result[name] = ToolInfo(name, None, False, None, meta["capabilities"])
            if logger:
                logger.info("tool_not_found", tool=name)
            continue
        ver, probe_ok, perr = _probe_version(binary, meta["version_args"])
        result[name] = ToolInfo(
            name, binary, True, ver, meta["capabilities"], probe_ok, perr,
        )
        if logger:
            logger.info("tool_found", tool=name, path=binary, version=ver,
                        probe_ok=probe_ok)
    return result


def snapshot_tools(tools: dict[str, ToolInfo], out_path: str) -> None:
    with open(out_path, "w") as f:
        json.dump({k: v.to_dict() for k, v in tools.items()}, f, indent=2)
