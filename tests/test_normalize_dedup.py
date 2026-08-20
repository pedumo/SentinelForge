"""Normalization + finding fingerprint tests."""
from core.normalize import (normalize_domain, normalize_url, extract_params,
                            is_ip_literal, clean_line)
from core.dedup import finding_fingerprint


def test_normalize_domain_scheme_and_port():
    assert normalize_domain("https://Www.Example.COM:8080/path") == "www.example.com"
    assert normalize_domain("example.com.") == "example.com"
    assert normalize_domain("notahost") is None
    assert is_ip_literal("10.0.0.1")
    assert not is_ip_literal("example.com")


def test_normalize_url_sorts_params_and_drops_fragment():
    # Host is case-normalized; path is NOT (paths are case-sensitive).
    a = normalize_url("https://EXAMPLE.com/path?b=2&a=1&b=3#frag")
    b = normalize_url("https://example.com/path?a=1&b=2&b=3")
    assert a == b
    # different paths stay different
    assert normalize_url("https://example.com/Path") != normalize_url("https://example.com/path")


def test_normalize_url_default_scheme():
    assert normalize_url("example.com/x").startswith("https://example.com/x")


def test_extract_params():
    params = extract_params("https://x.com/p?q=1&tok=abc&q=2")
    assert ("q", "1") in params and ("tok", "abc") in params and ("q", "2") in params


def test_clean_line():
    assert clean_line("  foo  ") == "foo"
    assert clean_line("   ") is None
    assert clean_line("") is None


def test_fingerprint_stable_across_case_and_fragment():
    f1 = finding_fingerprint(program="p", url="https://x.com/a?B=1&a=2#x",
                             template_id="T")
    f2 = finding_fingerprint(program="p", url="https://x.com/a?a=2&b=1",
                             template_id="t")
    assert f1 == f2


def test_fingerprint_distinguishes_parameters():
    a = finding_fingerprint(program="p", url="https://x.com/a?id=1", template_id="T")
    b = finding_fingerprint(program="p", url="https://x.com/a?name=1", template_id="T")
    assert a != b


def test_fingerprint_distinguishes_program_host_template_type():
    base = dict(url="https://x.com/a", template_id="T")
    assert finding_fingerprint(program="p1", **base) != finding_fingerprint(program="p2", **base)
    assert (finding_fingerprint(program="p", url="https://x.com/a", template_id="T")
            != finding_fingerprint(program="p", url="https://y.com/a", template_id="T"))
    assert (finding_fingerprint(program="p", url="https://x.com/a", template_id="T")
            != finding_fingerprint(program="p", url="https://x.com/a", template_id="U"))


def test_fingerprint_deterministic():
    r = lambda: finding_fingerprint(program="p", url="https://x.com/a/b?q=1&r=2",
                                    template_id="T", finding_type="cve")
    assert r() == r()
