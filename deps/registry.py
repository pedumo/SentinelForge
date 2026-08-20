"""Single source of truth for external hunting tools.

The registry describes how a tool is verified and, where practical on Debian/Kali,
how it can be installed. Installation is never performed through a shell string.
"""
from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class ToolSpec:
    name: str
    version_args: tuple[str, ...]
    capabilities: tuple[str, ...]
    tier: str = "OPTIONAL"
    installer: str | None = None
    package: str | None = None
    go_module: str | None = None

# Core pipeline capabilities. These are REQUIRED when enabled in the config.
# Enhancements remain optional and are installed only when requested.
TOOL_SPECS: dict[str, ToolSpec] = {
    "subfaster": ToolSpec("subfaster", ("-version",), ("passive_subdomains",), "REQUIRED", "go", go_module="github.com/melvinsh/subfaster/v2/cmd/subfaster@latest"),
    "assetfinder": ToolSpec("assetfinder", ("-h",), ("passive_subdomains",), "REQUIRED", "go", go_module="github.com/tomnomnom/assetfinder@latest"),
    "amass": ToolSpec("amass", ("-version",), ("passive_subdomains",), "OPTIONAL", "go", go_module="github.com/owasp-amass/amass/v4/cmd/amass@latest"),
    "findomain": ToolSpec("findomain", ("--version",), ("passive_subdomains",), "OPTIONAL"),
    "httpx": ToolSpec("httpx", ("-version",), ("http_probe", "tech_detect"), "OPTIONAL", "go", go_module="github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "katana": ToolSpec("katana", ("-version",), ("crawl",), "REQUIRED", "go", go_module="github.com/projectdiscovery/katana/cmd/katana@latest"),
    "gau": ToolSpec("gau", ("--version",), ("historical_urls",), "REQUIRED", "go", go_module="github.com/lc/gau/v2/cmd/gau@latest"),
    "waybackurls": ToolSpec("waybackurls", (), ("historical_urls",), "REQUIRED", "go", go_module="github.com/tomnomnom/waybackurls@latest"),
    "dnsx": ToolSpec("dnsx", ("-version",), ("dns_resolve",), "REQUIRED", "go", go_module="github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    "naabu": ToolSpec("naabu", ("-version",), ("port_scan",), "REQUIRED", "go", go_module="github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    "nuclei": ToolSpec("nuclei", ("-version",), ("vuln_scan",), "REQUIRED", "go", go_module="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "nmap": ToolSpec("nmap", ("--version",), ("port_scan",), "OPTIONAL", "apt", package="nmap"),
    "masscan": ToolSpec("masscan", ("--version",), ("port_scan",), "OPTIONAL", "apt", package="masscan"),
    "ffuf": ToolSpec("ffuf", ("-V",), ("fuzzing",), "OPTIONAL", "go", go_module="github.com/ffuf/ffuf/v2@latest"),
    "feroxbuster": ToolSpec("feroxbuster", ("--version",), ("crawl", "fuzzing"), "OPTIONAL", "apt", package="feroxbuster"),
    "gobuster": ToolSpec("gobuster", ("version",), ("fuzzing",), "OPTIONAL", "apt", package="gobuster"),
    "sqlmap": ToolSpec("sqlmap", ("--version",), ("sqli",), "OPTIONAL", "apt", package="sqlmap"),
    "wpscan": ToolSpec("wpscan", ("--version",), ("cms_scan",), "OPTIONAL", "apt", package="wpscan"),
    "whatweb": ToolSpec("whatweb", ("--version",), ("tech_detect",), "OPTIONAL", "apt", package="whatweb"),
    "wafw00f": ToolSpec("wafw00f", ("--version",), ("waf_detect",), "OPTIONAL", "apt", package="wafw00f"),
}

TOOL_REGISTRY = {k: {
    "version_args": list(v.version_args),
    "capabilities": list(v.capabilities),
    "tier": v.tier,
    "installer": v.installer,
    "package": v.package,
    "go_module": v.go_module,
} for k, v in TOOL_SPECS.items()}

TOOL_TIERS = {k: v.tier for k, v in TOOL_SPECS.items()}
