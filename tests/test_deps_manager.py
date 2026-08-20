"""Dependency manager tests using stub tools + the real environment."""
from deps.manager import (check_dependencies, detect_environment,
                          install_python_deps, TOOL_TIERS)


def test_detect_environment():
    env = detect_environment()
    assert env.os_name
    assert env.python
    assert env.arch


def test_check_dependencies_required_present(tmp_path):
    from tools.discovery import discover_tools
    tools = discover_tools(enabled=["subfaster"])
    checks = check_dependencies(tools)
    req = [c for c in checks if c.tier == "REQUIRED"]
    # Framework runtime dependencies are required; security tools are readiness-gated.
    runtime = [c for c in req if c.name in {"python3", "sqlite3-module", "yaml"}]
    assert all(c.present and c.verified for c in runtime), runtime


def test_check_dependencies_optional_missing(tmp_path):
    from tools.discovery import discover_tools
    # Hermetic: strict prefix mode so system-installed tools never leak in.
    tools = discover_tools(enabled=["subfaster"], path_prefix=str(tmp_path / "empty"),
                           strict_prefix=True)
    checks = {c.name: c for c in check_dependencies(tools)}
    assert checks["subfaster"].tier == "REQUIRED"
    assert checks["subfaster"].present is False  # not installed in the hermetic dir


def test_install_python_deps_missing_file():
    ok, msg = install_python_deps("/nonexistent/requirements.txt")
    assert ok is False and "not found" in msg


def test_tool_tiers_classified():
    assert TOOL_TIERS["subfaster"] == "REQUIRED"
    assert TOOL_TIERS["nmap"] == "OPTIONAL"
