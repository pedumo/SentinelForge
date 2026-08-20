"""Scope engine tests: matching, wildcards, exclusions, classification, active gate."""
import pytest

from scope.engine import (ScopeEngine, normalize_host, IN_SCOPE, OUT_OF_SCOPE,
                          UNKNOWN)


def rules(*items):
    """items: (rule_type, pattern, excluded)"""
    return [{"rule_type": t, "pattern": p, "excluded": e} for t, p, e in items]


def test_normalize_host_lower_and_trailing_dot():
    assert normalize_host("Example.COM.") == "example.com"


def test_domain_rule_matches_root_and_subdomains():
    e = ScopeEngine(1, rules(("domain", "example.com", False)))
    assert e.classify("example.com") == IN_SCOPE
    assert e.classify("www.example.com") == IN_SCOPE
    assert e.classify("a.b.example.com") == IN_SCOPE
    # not matched and not excluded -> UNKNOWN (never authorized)
    assert e.classify("example.org") == UNKNOWN
    assert e.classify("notexample.com") == UNKNOWN


def test_wildcard_rule_does_not_match_apex():
    e = ScopeEngine(1, rules(("wildcard", "*.example.com", False)))
    assert e.classify("www.example.com") == IN_SCOPE
    assert e.classify("example.com") == UNKNOWN  # apex not covered by wildcard


def test_subdomain_rule_cascades():
    e = ScopeEngine(1, rules(("subdomain", "api.example.com", False)))
    assert e.classify("api.example.com") == IN_SCOPE
    assert e.classify("x.api.example.com") == IN_SCOPE  # cascades deeper
    assert e.classify("example.com") == UNKNOWN


def test_exclusion_overrides_include():
    e = ScopeEngine(1, [
        *rules(("domain", "example.com", False)),
        *rules(("subdomain", "vpn.example.com", True)),
    ])
    assert e.classify("example.com") == IN_SCOPE
    assert e.classify("www.example.com") == IN_SCOPE
    assert e.classify("vpn.example.com") == OUT_OF_SCOPE
    assert e.classify("x.vpn.example.com") == OUT_OF_SCOPE  # excluded cascades


def test_unknown_when_include_exists_but_no_match():
    e = ScopeEngine(1, rules(("domain", "example.com", False)))
    assert e.classify("evil.com") == UNKNOWN


def test_no_scope_is_unknown_not_allowed():
    # No include rules => no defined scope => everything is UNKNOWN (refused by
    # the active gate). We never default to "everything is in scope."
    e = ScopeEngine(1, [])
    assert e.classify("anything.test") == UNKNOWN


def test_cidr_and_ip():
    e = ScopeEngine(1, [
        *rules(("cidr", "10.0.0.0/8", False)),
        *rules(("ip", "192.168.1.1", False)),
    ])
    assert e.classify("10.1.2.3") == IN_SCOPE
    assert e.classify("11.0.0.1") == UNKNOWN
    assert e.classify("192.168.1.1") == IN_SCOPE
    assert e.classify("192.168.1.2") == UNKNOWN


def test_iprange():
    e = ScopeEngine(1, rules(("iprange", "10.0.0.1-10.0.0.9", False)))
    assert e.classify("10.0.0.1") == IN_SCOPE
    assert e.classify("10.0.0.9") == IN_SCOPE
    assert e.classify("10.0.0.10") == UNKNOWN


def test_url_rule_prefix_match():
    e = ScopeEngine(1, rules(("url", "https://example.com/admin", False)))
    assert e.classify("https://example.com/admin/users") == IN_SCOPE
    assert e.classify("https://example.com/") == UNKNOWN
    assert e.classify("https://other.com/admin") == UNKNOWN


def test_active_gate_refuses_unknown_and_out_of_scope():
    e = ScopeEngine(1, rules(("domain", "example.com", False)))
    ok, reason = e.can_active_test("evil.com", program_authorized=True)
    assert not ok and reason == "unknown"
    ok, reason = e.can_active_test("vpn.example.com",
                                   asset={"active_authorized": 0},
                                   program_authorized=False)
    assert not ok


def test_active_gate_requires_program_authorization():
    e = ScopeEngine(1, rules(("domain", "example.com", False)))
    ok, reason = e.can_active_test("www.example.com", program_authorized=False)
    assert not ok and reason == "program_not_authorized"
    ok, reason = e.can_active_test("www.example.com", program_authorized=True)
    assert ok


def test_active_gate_asset_promotion_when_required():
    e = ScopeEngine(1, rules(("domain", "example.com", False)))
    ok, _ = e.can_active_test("www.example.com",
                              asset={"active_authorized": 0},
                              program_authorized=True,
                              require_asset_promotion=True)
    assert not ok
    ok, _ = e.can_active_test("www.example.com",
                              asset={"active_authorized": 1},
                              program_authorized=True,
                              require_asset_promotion=True)
    assert ok
