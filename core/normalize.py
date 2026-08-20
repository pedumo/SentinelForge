"""Normalization helpers shared across stages.

These are intentionally pure (no I/O) so they can be unit-tested directly.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit, parse_qsl


def clean_line(raw: str) -> str | None:
    s = raw.strip()
    if not s:
        return None
    return s


def normalize_domain(value: str) -> str | None:
    """Return a normalized bare hostname without scheme/path/port, or None."""
    if not value:
        return None
    s = value.strip()
    if "://" in s:
        s = urlsplit(s).netloc or urlsplit(s).path
    # strip port
    if ":" in s and not is_ip_literal(s):
        s = s.split(":", 1)[0]
    s = s.rstrip(".").strip().lower()
    if not s:
        return None
    # basic sanity: must contain a dot (or be an IP) to be a real host
    if not is_ip_literal(s) and "." not in s:
        return None
    return s


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_host_for_match(value: str) -> str:
    return normalize_domain(value) or value.lower().strip()


def normalize_url(raw: str, method: str = "GET") -> str:
    """Normalize a URL for dedup: lowercase scheme+host, keep path/query stable,
    drop fragments, sort query params (stable), default scheme to https."""
    s = raw.strip()
    if not ("://" in s):
        s = "https://" + s
    parts = urlsplit(s)
    scheme = (parts.scheme or "https").lower()
    host = (parts.netloc or "").lower()
    path = parts.path or "/"
    query = parts.query
    params = sorted(parse_qsl(query, keep_blank_values=True))
    new_query = "&".join(f"{k}={v}" for k, v in params)
    return urlunsplit((scheme, host, path, new_query, ""))


def extract_params(url: str) -> list[tuple[str, str]]:
    parts = urlsplit(url)
    return parse_qsl(parts.query, keep_blank_values=True)
