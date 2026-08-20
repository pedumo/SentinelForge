"""Scope matching engine.

Design:
  - Rules are per-program include/exclude entries with a `rule_type`.
  - Classification precedence: an exclusion match wins (OUT_OF_SCOPE). Otherwise an
    include match wins (IN_SCOPE). If the program defines include rules but the asset
    matches none of them, the asset is UNKNOWN (it was only discovered, not authorized).
  - The engine is pure (no I/O) so it is trivially unit-testable.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from database.repository import Repository

# Classification outcomes
IN_SCOPE = "in_scope"
OUT_OF_SCOPE = "out_of_scope"
UNKNOWN = "unknown"

# Validation / classification status for the active boundary
AUTHORIZED = "authorized"
UNAUTHORIZED = "unauthorized"


def normalize_host(host: str) -> str:
    """Normalize a hostname for matching: lowercase, strip trailing dot, IDNA."""
    h = host.strip().lower().rstrip(".")
    try:
        return h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return h


def _is_subdomain(host: str, parent: str) -> bool:
    """host is a strict subdomain of parent (host != parent)."""
    return host.endswith("." + parent)


class ScopeEngine:
    def __init__(self, program_id: int, rules: list):
        self.program_id = program_id
        self.includes: list = [r for r in rules if not r["excluded"]]
        self.excludes: list = [r for r in rules if r["excluded"]]
        self._has_include = bool(self.includes)

    # ---------- rule matching ----------
    def _match_domain(self, pattern: str, value: str) -> bool:
        p = normalize_host(pattern)
        v = normalize_host(value)
        if "." not in p:
            return False
        return v == p or _is_subdomain(v, p)

    def _match_wildcard(self, pattern: str, value: str) -> bool:
        star = pattern.strip().startswith("*.")
        base = pattern.strip().lstrip("*.") if star else pattern.strip()
        p = normalize_host(base)
        v = normalize_host(value)
        return _is_subdomain(v, p)

    def _match_subdomain(self, pattern: str, value: str) -> bool:
        p = normalize_host(pattern)
        v = normalize_host(value)
        # A "subdomain" rule matches the named host AND anything beneath it, so
        # exclusions naturally cascade to deeper subdomains.
        return v == p or _is_subdomain(v, p)

    def _match_ip(self, pattern: str, value: str) -> bool:
        return pattern.strip() == value.strip()

    def _match_cidr(self, pattern: str, value: str) -> bool:
        try:
            return ipaddress.ip_address(value) in ipaddress.ip_network(pattern, strict=False)
        except (ValueError, AttributeError):
            return False

    def _match_iprange(self, pattern: str, value: str) -> bool:
        try:
            lo, hi = pattern.split("-", 1)
            ip = ipaddress.ip_address(value)
            return ipaddress.ip_address(lo.strip()) <= ip <= ipaddress.ip_address(hi.strip())
        except (ValueError, AttributeError):
            return False

    def _match_url(self, pattern: str, value: str) -> bool:
        p = urlsplit(pattern if "://" in pattern else "https://" + pattern)
        v = urlsplit(value if "://" in value else "https://" + value)
        if normalize_host(p.hostname or "") != normalize_host(v.hostname or ""):
            return False
        ppath = p.path or ""
        vpath = v.path or "/"
        return vpath == ppath or vpath.startswith(ppath if ppath else "/")

    def _match(self, rule: dict, value: str) -> bool:
        rt = rule["rule_type"]
        pat = rule["pattern"]
        if rt == "domain":
            return self._match_domain(pat, value)
        if rt == "wildcard":
            return self._match_wildcard(pat, value)
        if rt == "subdomain":
            return self._match_subdomain(pat, value)
        if rt == "ip":
            return self._match_ip(pat, value)
        if rt == "cidr":
            return self._match_cidr(pat, value)
        if rt == "iprange":
            return self._match_iprange(pat, value)
        if rt == "url":
            return self._match_url(pat, value)
        return False

    # ---------- classification ----------
    def classify(self, value: str) -> str:
        """Classify a host/IP/URL value against scope rules.

        Precedence: exclusion > include > UNKNOWN. A value that matches no include
        rule (and no exclusion) is UNKNOWN: it was only discovered, never
        authorized. A program with no include rules at all yields UNKNOWN for
        everything (no defined scope), which the active gate refuses.
        """
        for rule in self.excludes:
            if self._match(rule, value):
                return OUT_OF_SCOPE
        for rule in self.includes:
            if self._match(rule, value):
                return IN_SCOPE
        return UNKNOWN

    def is_in_scope(self, value: str) -> bool:
        return self.classify(value) == IN_SCOPE

    def decide(self, value: str) -> tuple[str, str]:
        """Return (classification, reason) for a value.

        Records *why* an asset was accepted/rejected so downstream modules and
        the report can be transparent. Exclusion matches return a specific reason;
        include matches return the matched rule; otherwise unknown.
        """
        for rule in self.excludes:
            if self._match(rule, value):
                return OUT_OF_SCOPE, f"excluded_by:{rule['rule_type']}:{rule['pattern']}"
        for rule in self.includes:
            if self._match(rule, value):
                return IN_SCOPE, f"matched_by:{rule['rule_type']}:{rule['pattern']}"
        if self.includes:
            return UNKNOWN, "no_include_rule_matched"
        return UNKNOWN, "no_scope_rules_defined"

    def can_active_test(self, value: str, asset: dict | None = None,
                        program_authorized: bool = False,
                        require_asset_promotion: bool = False) -> tuple[bool, str]:
        """Active-testing gate.

        A value is active-test eligible only when:
          1. it is IN_SCOPE (unknown/out-of-scope are refused), and
          2. the program has active testing authorized (i.e. the operator passed
             --allow-active AND the program record has active_testing_authorized=1).

        Optional per-asset promotion (`require_asset_promotion=True`) forces an
        explicit asset.active_authorized=1 before it can be actively tested — an
        additional safety valve a program may enable.
        """
        cls = self.classify(value)
        if cls == OUT_OF_SCOPE:
            return False, "out_of_scope"
        if cls == UNKNOWN:
            return False, "unknown"
        if not program_authorized:
            return False, "program_not_authorized"
        if require_asset_promotion:
            if asset is not None and not asset["active_authorized"]:
                return False, "asset_not_authorized"
        return True, AUTHORIZED


def build_engine(repo: Repository, program_id: int) -> ScopeEngine:
    return ScopeEngine(program_id, repo.list_scope_rules(program_id))
