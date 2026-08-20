"""Typed configuration loading + validation from YAML, with env overrides.

Configuration is deliberately kept out of Python source. This module:
  - loads a YAML file
  - applies defaults for any missing keys
  - validates values and types
  - allows overrides via HUNT_* environment variables
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Default configuration emitted by `hunt init` if no config file exists.
DEFAULT_CONFIG: dict[str, Any] = {
    "database": {"path": "~/.hunt/hunt.db"},
    "output_dir": "~/.hunt/out",
    "logging": {"level": "INFO", "json_file": "~/.hunt/hunt.log", "redact_secrets": True},
    "timeouts": {"subprocess": 600, "http": 15, "dns": 10, "port_scan": 300},
    "rate": {
        "http_requests_per_second": 10,
        "port_scan_packets_per_second": 1000,
        "dns_queries_per_second": 20,
    },
    "concurrency": {"http_threads": 20, "dns_threads": 10, "port_scan_workers": 20},
    "tools": {
        "enabled": [
            "subfaster", "assetfinder", "amass", "findomain", "httpx", "katana",
            "gau", "waybackurls", "dnsx", "naabu", "nmap", "nuclei",
            "whatweb", "wafw00f",
        ],
        "path_prefix": "",
    },
    "nuclei": {
        "severity": ["low", "medium", "high", "critical"],
        "include_templates": [],
        "exclude_templates": [],
        "tags": [],
        "rate_limit": 150,
        "bulk_size": 25,
        "concurrency": 50,
    },
    "ports": {
        "default_profile": "top-1000",
        "profiles": {
            "top-100": "100,443,445,3389,5000,8000,8080,8443,8888",
            "top-1000": "1-1024,3306,3389,5432,5900,6379,8080,8443,8888,9200,27017,"
                        "11211,6379,5000,8081,8082,8000,4500,10000",
            "all": "1-65535",
        },
    },
    "safety": {"max_scope_rules_per_program": 1000, "refuse_unknown_targets": True},
    "client": {
        "timeout": 15,
        "connect_timeout": 5,
        "max_body_bytes": 2097152,
        "max_redirects": 5,
        "verify_tls": True,
        "retries": 2,
    },
    "engines": {
        "sqli": {"enabled": True, "time_repeats": 3, "min_time_delta_sec": 2.0,
                 "union_testing": False},
        "xss": {"enabled": True, "dom_analysis": True},
        "ssrf": {"enabled": True, "listen_host": "127.0.0.1", "listen_port": 0,
                 "public_base": ""},
        "lfi": {"enabled": True},
        "redirect": {"enabled": True},
        "cors": {"enabled": True},
        "idor": {"enabled": True, "require_identities": True},
        "misconfig": {"enabled": True},
        "auth": {"enabled": True},
    },
    "candidates": {"max_per_program": 3000, "max_params_per_url": 10},
    "js": {"max_files": 500, "max_file_bytes": 2097152, "fetch_sourcemaps": False},
    "api": {"try_common_paths": True, "graphql_introspection": True},
    "wellknown": {
        "paths": [
            "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
            "/crossdomain.xml", "/openapi.json", "/swagger.json", "/swagger/index.html",
            "/v2/api-docs", "/v3/api-docs", "/api/swagger.json", "/graphql",
            "/actuator", "/server-status", "/.git/config", "/.env",
        ]
    },
    "auth": {"profiles": []},   # operator-supplied identities: [{name, headers, cookies}]
    "ai": {"enabled": False, "llm_endpoint": "", "api_key": "", "mode": "heuristic"},
    "intelligence": {
        "enabled": True,
        "max_graph_nodes": 50000,
        "stale_asset_days": 90,
        "cloud_indicators": True,
    },
    "research": {
        "enabled": True,
        "max_hypotheses": 2000,
        "require_explicit_identity_pairs": True,
        "allow_mutating_workflow_tests": False,
        "max_concurrent_workflow_requests": 2,
    },
    "business_logic": {
        "enabled": True,
        "auto_execute_races": False,
        "max_race_workers": 2,
    },
    "valuation": {
        "enabled": True,
        "decay_weeks": 16,
        "default_payout_tier": "standard",
        "min_ev_per_hour": 0.0,
    },
}


def _expand(s: str) -> str:
    return os.path.expanduser(os.path.expandvars(s))


@dataclass
class Config:
    raw: dict[str, Any]
    db_path: str
    output_dir: str
    log_level: str
    log_json_file: str
    redact_secrets: bool
    timeouts: dict[str, float]
    rate: dict[str, float]
    concurrency: dict[str, int]
    tools_enabled: list[str]
    tool_path_prefix: str
    nuclei: dict[str, Any]
    ports: dict[str, Any]
    safety: dict[str, Any]
    client: dict[str, Any]
    engines: dict[str, Any]
    candidates: dict[str, Any]
    js: dict[str, Any]
    api: dict[str, Any]
    wellknown: dict[str, Any]
    auth: dict[str, Any]
    intelligence: dict[str, Any]
    research: dict[str, Any]
    business_logic: dict[str, Any]
    valuation: dict[str, Any]

    @property
    def is_empty(self) -> bool:
        return not self.raw


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _env_overrides(raw: dict) -> dict:
    mapping = {
        "HUNT_DB": ("database", "path"),
        "HUNT_OUTPUT_DIR": ("output_dir",),
        "HUNT_LOG_LEVEL": ("logging", "level"),
        "HUNT_LOG_FILE": ("logging", "json_file"),
        "HUNT_HTTP_RPS": ("rate", "http_requests_per_second"),
        "HUNT_PORT_RATE": ("rate", "port_scan_packets_per_second"),
        "HUNT_HTTP_THREADS": ("concurrency", "http_threads"),
        "HUNT_TOOL_PREFIX": ("tools", "path_prefix"),
    }
    for env, path in mapping.items():
        val = os.environ.get(env)
        if val is None:
            continue
        node = raw
        for key in path[:-1]:
            node = node.setdefault(key, {})
        key = path[-1]
        # coerce to the type of the default value (env vars arrive as strings)
        default = _default_at(raw, path)
        if isinstance(default, bool):
            val = val.lower() in ("1", "true", "yes")
        elif isinstance(default, int):
            try:
                val = int(val)
            except ValueError:
                val = float(val)
        elif isinstance(default, float):
            val = float(val)
        node[key] = val
    return raw


def _default_at(raw: dict, path: tuple[str, ...]):
    node = raw
    for key in path:
        if isinstance(node, dict):
            node = node.get(key)
        else:
            return None
    return node


def _validate(raw: dict) -> list[str]:
    errors: list[str] = []
    # type checks on critical numeric/string fields
    checks = [
        (("rate", "http_requests_per_second"), (int, float)),
        (("rate", "port_scan_packets_per_second"), (int, float)),
        (("rate", "dns_queries_per_second"), (int, float)),
        (("concurrency", "http_threads"), (int,)),
        (("concurrency", "dns_threads"), (int,)),
        (("concurrency", "port_scan_workers"), (int,)),
        (("timeouts", "subprocess"), (int, float)),
        (("nuclei", "rate_limit"), (int,)),
        (("nuclei", "bulk_size"), (int,)),
        (("nuclei", "concurrency"), (int,)),
    ]
    for path, types in checks:
        node = raw
        ok = True
        for key in path:
            if not isinstance(node, dict) or key not in node:
                ok = False
                break
            node = node[key]
        if ok and not isinstance(node, types):
            errors.append(f"{'.'.join(path)} must be {types}, got {type(node).__name__}")
    return errors


def load_config(path: str | os.PathLike | None = None) -> Config:
    """Load config from file (or default), apply env overrides, validate."""
    raw = jsonish(DEFAULT_CONFIG)
    if path and Path(path).exists():
        with open(path) as f:
            file_cfg = yaml.safe_load(f) or {}
        raw = _deep_merge(raw, file_cfg)
    raw = _env_overrides(raw)

    errors = _validate(raw)
    if errors:
        raise ValueError("Invalid configuration:\n - " + "\n - ".join(errors))

    log_cfg = raw["logging"]
    tools = raw["tools"]
    db_path = _expand(raw["database"]["path"])
    output_dir = _expand(raw["output_dir"])
    return Config(
        raw=raw,
        db_path=db_path,
        output_dir=output_dir,
        log_level=str(log_cfg["level"]).upper(),
        log_json_file=_expand(log_cfg["json_file"]),
        redact_secrets=bool(log_cfg.get("redact_secrets", True)),
        timeouts=raw["timeouts"],
        rate=raw["rate"],
        concurrency=raw["concurrency"],
        tools_enabled=list(tools["enabled"]),
        tool_path_prefix=_expand(tools.get("path_prefix", "")),
        nuclei=raw["nuclei"],
        ports=raw["ports"],
        safety=raw["safety"],
        client=raw["client"],
        engines=raw["engines"],
        candidates=raw["candidates"],
        js=raw["js"],
        api=raw["api"],
        wellknown=raw["wellknown"],
        auth=raw["auth"],
        intelligence=raw["intelligence"],
        research=raw["research"],
        business_logic=raw["business_logic"],
        valuation=raw["valuation"],
    )


def jsonish(obj):
    """Round-trip via JSON to drop YAML non-native types."""
    import json as _json
    return _json.loads(_json.dumps(obj))


def write_default_config(path: str = "~/.hunt/config.yaml") -> None:
    expanded = Path(os.path.expanduser(os.path.expandvars(path)))
    expanded.parent.mkdir(parents=True, exist_ok=True)
    expanded.write_text(yaml.safe_dump(DEFAULT_CONFIG, sort_keys=False))
