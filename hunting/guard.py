"""Centralized request authorization for the hunting layer.

Every request issued by an engine or discovery probe MUST pass through
authorize_request(). No module may bypass this gate. This is the single point
where scope + authorization are enforced for the built-in HTTP machinery.

Rules (stricter than the stage-level gate for active testing):
  - schemes limited to http/https
  - host must classify as IN_SCOPE (exclusions win; unknown is refused)
  - when `require_active` is set, the operator must have passed --allow-active
    AND the program must have active_testing_authorized=1 (mirrors
    scanning.gate.require_active) AND the safety config must not refuse unknown.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from core.normalize import normalize_host_for_match
from scope.engine import IN_SCOPE


class ScopeDenied(Exception):
    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(f"scope authorization denied for {url}: {reason}")


def host_of_url(url: str) -> str:
    """Return the normalized host of a URL, or raise ScopeDenied on garbage."""
    if not isinstance(url, str) or not url.strip():
        raise ScopeDenied(url, "empty URL")
    if any(ch.isspace() for ch in url):
        raise ScopeDenied(url, "whitespace in URL")
    if "://" not in url:
        url = "https://" + url
    try:
        parts = urlsplit(url)
    except ValueError as e:
        raise ScopeDenied(url, f"malformed URL: {e}") from e
    if parts.scheme not in ("http", "https"):
        raise ScopeDenied(url, f"unsupported scheme {parts.scheme!r}")
    if not parts.hostname:
        raise ScopeDenied(url, "URL has no host")
    return normalize_host_for_match(parts.hostname)


def authorize_request(ctx, url: str, require_active: bool = True) -> str:
    """Central gate. Returns the normalized host when the request is authorized.

    Raises ScopeDenied otherwise. This must be called by every request the
    hunting engines send; the HTTP client enforces it too.
    """
    host = host_of_url(url)
    engine = ctx.ensure_engine()
    cls = engine.classify(host)
    if cls != IN_SCOPE:
        raise ScopeDenied(url, f"host is {cls}")
    if require_active:
        prog = ctx.repo.get_program(ctx.program_id)
        if not ctx.allow_active:
            raise ScopeDenied(url, "no --allow-active flag")
        if not prog or not prog["active_testing_authorized"]:
            raise ScopeDenied(url, "program active_testing_authorized is not set")
        if ctx.config.safety.get("refuse_unknown_targets", True):
            # classify() already guarantees IN_SCOPE; this is a belt-and-braces
            # check that no future code path weakens the gate.
            if engine.classify(host) != IN_SCOPE:
                raise ScopeDenied(url, "unknown target refused")
    return host