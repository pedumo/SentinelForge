"""Tool discovery tests using stub binaries in a temp dir."""
import os
import stat

from tools.discovery import discover_tools, TOOL_REGISTRY


def _make_stub(dirpath, name, version_out="v1.0.0"):
    p = os.path.join(dirpath, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n")
        f.write("if [ \"$1\" = \"-version\" ] || [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-V\" ] || [ \"$1\" = \"version\" ]; then\n")
        f.write(f"  echo '{version_out}'\n")
        f.write("else\n  echo 'stub'\nfi\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p


def test_discovers_present_and_absent(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_stub(bin_dir, "subfaster", "v2.5.1")
    _make_stub(bin_dir, "nuclei", "v3.0.0")
    tools = discover_tools(enabled=["subfaster", "nuclei", "amass"],
                           path_prefix=str(bin_dir), strict_prefix=True)
    assert tools["subfaster"].found
    assert tools["subfaster"].version == "v2.5.1"
    assert tools["nuclei"].found
    assert tools["amass"].found is False
    assert "passive_subdomains" in tools["subfaster"].capabilities


def test_disabled_tool_marked(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_stub(bin_dir, "subfaster")
    tools = discover_tools(enabled=["nuclei"], path_prefix=str(bin_dir))
    assert tools["subfaster"].found is False
    assert tools["subfaster"].probe_error == "disabled"


def test_missing_binary_not_found():
    tools = discover_tools(enabled=["subfaster"], path_prefix="/nonexistent",
                           strict_prefix=True)
    assert tools["subfaster"].found is False

def test_failed_version_probe_is_not_verified(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    p = bin_dir / "subfaster"
    p.write_text("#!/bin/sh\necho 'bad version output'\nexit 7\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    tools = discover_tools(enabled=["subfaster"], path_prefix=str(bin_dir))
    assert tools["subfaster"].found is True
    assert tools["subfaster"].version_probe_ok is False
    assert "exited with code 7" in tools["subfaster"].probe_error
