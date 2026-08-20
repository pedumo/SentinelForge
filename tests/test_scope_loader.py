"""Scope.yaml loader tests: validation, wildcards, exclusions, rejections."""
import pytest

from scope.loader import (load_scope_file, engine_from_scope, port_allowed,
                          _classify_entry)
from scope.engine import IN_SCOPE, OUT_OF_SCOPE, UNKNOWN


def test_classify_bare_domain_is_domain_rule(tmp_path):
    t, p, ok = _classify_entry("example.com")
    assert t == "domain" and ok and p == "example.com"


def test_classify_wildcard(tmp_path):
    t, p, ok = _classify_entry("*.example.com")
    assert t == "wildcard" and p == "example.com" and ok


def test_classify_subdomain(tmp_path):
    t, p, ok = _classify_entry("sub.example.com")
    assert t == "subdomain" and ok


def test_classify_cidr_valid_and_invalid(tmp_path):
    t, p, ok = _classify_entry("10.0.0.0/8")
    assert t == "cidr" and ok
    t, p, ok = _classify_entry("not-a-cidr/99")
    assert not ok


def test_classify_ip_and_range(tmp_path):
    t, p, ok = _classify_entry("192.168.1.1")
    assert t == "ip" and ok
    t, p, ok = _classify_entry("10.0.0.1-10.0.0.9")
    assert t == "iprange" and ok


def test_classify_malformed_rejected(tmp_path):
    _, _, ok = _classify_entry("!!bad host!!")
    assert not ok
    _, _, ok = _classify_entry("")
    assert not ok


def test_scope_file_targets_and_excludes(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("""
targets:
  - example.com
  - "*.cdn.example.com"
exclude:
  - "admin.example.com"
allowed_ports: [80, 443, 8080]
authorized: true
""")
    cfg = load_scope_file(f)
    assert cfg.authorized is True
    assert 8080 in cfg.allowed_ports
    includes = [r for r in cfg.rules if not r["excluded"]]
    excludes = [r for r in cfg.rules if r["excluded"]]
    assert len(includes) == 2 and len(excludes) == 1
    e = engine_from_scope(cfg)
    assert e.classify("example.com") == IN_SCOPE
    assert e.classify("www.example.com") == IN_SCOPE
    assert e.classify("cdn.example.com") == IN_SCOPE
    assert e.classify("admin.example.com") == OUT_OF_SCOPE


def test_scope_file_rejects_malformed_entries(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("""
targets:
  - "!!bad!!"
exclude: []
authorized: false
""")
    cfg = load_scope_file(f)
    assert len(cfg.rejections) == 1
    assert cfg.rejections[0]["reason"].startswith("malformed")
    # a config with only malformed targets has no rules
    assert cfg.rules == []


def test_port_allowed():
    from scope.loader import ScopeConfig
    cfg = ScopeConfig(program_name="x", allowed_ports=[80, 443])
    assert port_allowed(cfg, 443)
    assert not port_allowed(cfg, 8443)
