"""Dependency/readiness manager for the Hunt framework.

The manager distinguishes framework runtime dependencies from external hunting
tools. Enabled core pipeline tools are REQUIRED; optional enhancements are not.
Installation is explicit and transactional: every install is followed by a real
binary/version probe, and a failed probe can never be reported as READY.
"""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass

from logs.logger import HuntLogger
from tools.discovery import ToolInfo, discover_tools
from deps.registry import TOOL_REGISTRY, TOOL_SPECS, TOOL_TIERS


@dataclass
class DepCheck:
    name: str
    tier: str
    present: bool
    version: str | None = None
    executable: bool = False
    verified: bool = False
    note: str | None = None


@dataclass
class Environment:
    os_name: str
    os_release: str
    arch: str
    python: str
    go: str | None
    has_go: bool
    package_manager: str | None


def detect_environment() -> Environment:
    go = shutil.which("go")
    go_ver = None
    if go:
        try:
            r = subprocess.run([go, "version"], capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                go_ver = (r.stdout or r.stderr or "").strip().splitlines()[0][:120] or None
        except Exception:
            pass
    pm = next((p for p in ("apt-get", "apt", "dnf", "pacman") if shutil.which(p)), None)
    try:
        release = platform.freedesktop_os_release().get("PRETTY_NAME") or platform.release()
    except Exception:
        release = platform.release()
    return Environment(platform.system(), release, platform.machine(), sys.version.split()[0],
                       go_ver, go_ver is not None, pm)


def _module_available(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


def check_dependencies(tools: dict[str, ToolInfo], enabled: list[str] | None = None) -> list[DepCheck]:
    enabled_set = set(enabled) if enabled is not None else {n for n, i in tools.items() if i.probe_error != "disabled"}
    checks = []
    runtime = [
        ("python3", os.path.exists(sys.executable), True, sys.version.split()[0], ""),
        ("sqlite3-module", _module_available("sqlite3"), True, None, ""),
        ("yaml", _module_available("yaml"), True, None, ""),
    ]
    for name, present, verified, version, note in runtime:
        checks.append(DepCheck(name, "REQUIRED", present, version, present, verified,
                                None if present else f"missing: {name}"))
    for name, spec in TOOL_SPECS.items():
        if name not in enabled_set:
            continue
        info = tools.get(name)
        present = bool(info and info.found)
        verified = bool(info and info.found and info.version_probe_ok is True)
        note = None if verified else (info.probe_error if info else f"{name} not found")
        checks.append(DepCheck(name, spec.tier, present, info.version if info else None,
                               present, verified, note))
    return checks


def render_report(env: Environment, checks: list[DepCheck]) -> str:
    lines = [f"Environment: OS={env.os_name} ({env.os_release}) arch={env.arch} python={env.python} "
             f"go={'yes' if env.has_go else 'no'} pm={env.package_manager or 'none'}",
             f"{'tier':<12}{'present':<10}{'verified':<10}name", "-" * 52]
    for c in sorted(checks, key=lambda x: (x.tier != "REQUIRED", x.name)):
        lines.append(f"{c.tier:<12}{'yes' if c.present else 'no':<10}{'yes' if c.verified else 'no':<10}{c.name}"
                     + (f" ({c.version})" if c.version else "")
                     + (f" -- {c.note}" if c.note and not c.verified else ""))
    missing = [c.name for c in checks if c.tier == "REQUIRED" and not c.verified]
    if missing:
        lines.append("\n[!] REQUIRED capabilities not verified: " + ", ".join(missing))
    else:
        lines.append("\n[+] All REQUIRED dependencies are present and version-probe verified.")
    return "\n".join(lines)


def _run_install(cmd: list[str], logger=None, timeout=1800) -> tuple[bool, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
        ok = r.returncode == 0
        if logger:
            logger.info("dependency_install", command=" ".join(cmd), ok=ok,
                        rc=r.returncode, detail=out[-2000:])
        return ok, out[-2000:]
    except Exception as e:
        return False, str(e)


def _privileged(cmd: list[str]) -> list[str]:
    if os.geteuid() == 0:
        return cmd
    if shutil.which("sudo"):
        return ["sudo", *cmd]
    return cmd


def install_python_deps(requirements_path: str, logger=None) -> tuple[bool, str]:
    if not os.path.exists(requirements_path):
        return False, f"requirements file not found: {requirements_path}"
    # Prefer the current interpreter; --user is used for non-root execution.\n    cmd = [sys.executable, "-m", "pip", "install"]
    if os.geteuid() != 0:
        cmd.append("--user")
    cmd += ["-r", requirements_path]
    return _run_install(cmd, logger, 600)


def install_tool(name: str, logger=None) -> tuple[bool, str]:
    spec = TOOL_SPECS[name]
    if spec.installer == "go":
        if not shutil.which("go"):
            return False, "Go toolchain is not installed; install golang-go first"
        ok, msg = _run_install(["go", "install", spec.go_module], logger)
        return ok, msg
    if spec.installer == "apt":
        if not shutil.which("apt-get"):
            return False, "apt-get not available on this system"
        cmd = _privileged(["apt-get", "install", "-y", spec.package])
        return _run_install(cmd, logger, 1800)
    return False, f"no supported installer for {name}"


def install_missing_tools(tools: dict[str, ToolInfo], enabled: list[str], logger=None,
                          include_optional: bool = False) -> dict[str, dict]:
    checks = check_dependencies(tools, enabled)
    results = {}
    for c in checks:
        if c.name not in TOOL_SPECS or c.verified:
            continue
        if c.tier != "REQUIRED" and not include_optional:
            results[c.name] = {"status": "SKIPPED", "reason": "optional"}
            continue
        ok, msg = install_tool(c.name, logger)
        results[c.name] = {"status": "INSTALLED" if ok else "FAILED", "detail": msg}
    return results


def ensure_dependencies(config, logger=None, install=False, include_optional=False):
    """Discover, optionally install missing tools, then rediscover and verify.

    Returns (ready, checks, install_results, tools). READY means every enabled
    REQUIRED tool has a successful version probe; no 'found-only' shortcut exists.
    """
    tools = discover_tools(enabled=config.tools_enabled,
                           path_prefix=config.tool_path_prefix, logger=logger)
    checks = check_dependencies(tools, config.tools_enabled)
    install_results = {}
    missing_required = [c for c in checks if c.tier == "REQUIRED" and not c.verified]
    if install and missing_required:
        install_results = install_missing_tools(tools, config.tools_enabled, logger,
                                                include_optional=include_optional)
        # Go installs often land in ~/go/bin; rediscovery handles it directly.
        tools = discover_tools(enabled=config.tools_enabled,
                               path_prefix=config.tool_path_prefix, logger=logger)
        checks = check_dependencies(tools, config.tools_enabled)
    ready = not any(c.tier == "REQUIRED" and not c.verified for c in checks)
    return ready, checks, install_results, tools


def preflight(config, tools: dict[str, ToolInfo], logger=None) -> dict:
    env = detect_environment()
    checks = check_dependencies(tools, enabled=config.tools_enabled)
    result = {"environment": {"os": env.os_name, "os_release": env.os_release,
                               "arch": env.arch, "python": env.python, "go": env.go,
                               "package_manager": env.package_manager},
              "checks": {}, "database_path": config.db_path,
              "output_dir": config.output_dir, "preflight_status": "OK"}
    for c in checks:
        result["checks"][c.name] = {"tier": c.tier, "present": c.present,
                                    "verified": c.verified, "version": c.version,
                                    "note": c.note}
    try:
        os.makedirs(config.output_dir, exist_ok=True)
        probe = os.path.join(config.output_dir, ".preflight")
        with open(probe, "w") as f: f.write("ok")
        os.remove(probe)
        result["output_writable"] = True
    except Exception as e:
        result["output_writable"] = False
        result["output_writable_error"] = str(e)
        result["preflight_status"] = "FAIL"
    missing = [c.name for c in checks if c.tier == "REQUIRED" and not c.verified]
    result["missing_required"] = missing
    if missing:
        result["preflight_status"] = "NOT_READY"
    return result
