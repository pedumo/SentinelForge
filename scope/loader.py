"""Strict scope loader: parse scope.yaml into validated scope rules + program config.

The pipeline must NOT accept arbitrary targets. All targets and exclusions are
normalized, validated, and only converted into rules that are themselves valid.
Malformed entries are rejected with a specific reason (never silently dropped
into scope).
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scope.engine import ScopeEngine, normalize_host, IN_SCOPE, OUT_OF_SCOPE, UNKNOWN

_RE_VALID_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_RE_WILDCARD = re.compile(r"^\*\." + _RE_VALID_HOST.pattern + r"$")


@dataclass
class ScopeConfig:
    program_name: str
    rules: list[dict] = field(default_factory=list)  # {rule_type, pattern, excluded}
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443])
    authorized: bool = False
    rejections: list[dict] = field(default_factory=list)  # {value, reason}
    source: str = ""


def _classify_entry(value: str) -> tuple[str, str, bool]:
    """Return (rule_type, pattern, ok) for a raw scope entry."""
    v = value.strip()
    if not v:
        return "domain", v, False
    # wildcard
    if v.startswith("*."):
        base = v[2:].lower().rstrip(".")
        if _RE_VALID_HOST.match(base):
            return "wildcard", base, True
        return "wildcard", v, False
    # URL
    if "://" in v:
        from urllib.parse import urlsplit
        p = urlsplit(v)
        if p.hostname and _RE_VALID_HOST.match(p.hostname.lower().rstrip(".")):
            return "url", v, True
        return "url", v, False
    # IP / CIDR / range
    if _looks_like_ip(v):
        try:
            ip = ipaddress.ip_address(v)
            return "ip", str(ip), True
        except ValueError:
            return "ip", v, False
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr", v, True
        except ValueError:
            return "cidr", v, False
    if "-" in v and _looks_like_ip(v.split("-", 1)[0]):
        lo, hi = (x.strip() for x in v.split("-", 1))
        try:
            a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
            if a.version != b.version or a > b:
                return "iprange", v, False
            return "iprange", v, True
        except ValueError:
            return "iprange", v, False
    # hostname
    host = normalize_host(v)
    if not _RE_VALID_HOST.match(host) or "." not in host:
        return "domain", v, False
    # root domain (2 labels) -> domain rule (apex + subs); deeper -> subdomain rule
    labels = host.split(".")
    rule_type = "domain" if len(labels) <= 2 else "subdomain"
    return rule_type, host, True


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load_scope_file(path: str | os.PathLike, program_name: str | None = None) -> ScopeConfig:
    """Load and validate a scope.yaml file."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"scope file not found: {path}")
    with open(p) as f:
        data = yaml.safe_load(f) or {}

    name = program_name or data.get("program") or p.stem
    cfg = ScopeConfig(program_name=name, source=str(p),
                      allowed_ports=_parse_ports(data.get("allowed_ports")),
                      authorized=bool(data.get("authorized", False)))

    for entry in data.get("targets", []) or []:
        rule_type, pattern, ok = _classify_entry(entry)
        if not ok:
            cfg.rejections.append({"value": entry, "reason": f"malformed_{rule_type}"})
            continue
        cfg.rules.append({"rule_type": rule_type, "pattern": pattern, "excluded": False})

    for entry in data.get("exclude", []) or []:
        rule_type, pattern, ok = _classify_entry(entry)
        if not ok:
            cfg.rejections.append({"value": entry, "reason": f"malformed_{rule_type}"})
            continue
        cfg.rules.append({"rule_type": rule_type, "pattern": pattern, "excluded": True})

    if not cfg.rules and not cfg.rejections:
        raise ValueError(f"scope file {path} defines no targets")
    return cfg


def _parse_ports(raw) -> list[int]:
    if raw is None:
        return [80, 443]
    out = []
    for p in raw:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if 1 <= p <= 65535:
            out.append(p)
    return out or [80, 443]


def engine_from_scope(cfg: ScopeConfig) -> ScopeEngine:
    return ScopeEngine(cfg.program_name, cfg.rules)


def port_allowed(cfg: ScopeConfig, port: int) -> bool:
    return port in cfg.allowed_ports
