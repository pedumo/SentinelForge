"""Endpoint classification.

This is *classification only* — it labels endpoints by interest class for human
review. It never triggers requests or performs exploitation.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, parse_qsl

# Heuristic patterns -> interest class
_RULES: list[tuple[str, re.Pattern]] = [
    ("authentication", re.compile(r"(login|signin|sign-in|auth|authenticate|oauth|"
                                   r"session|sso|saml|token|jwt|forgot|reset|register|signup)", re.I)),
    ("admin", re.compile(r"(/admin|administrator|/manage|/management|/console|backoffice|"
                          r"operator|/dashboard)", re.I)),
    ("api", re.compile(r"(/api/|/v\d+/|/rest/|/graphql|/wp-json|/api$|\.json|\.xml$)", re.I)),
    ("graphql", re.compile(r"(graphql|gql|playground|introspection)", re.I)),
    ("upload", re.compile(r"(upload|files|import|media|assets/upload)", re.I)),
    ("download", re.compile(r"(download|export|download\.php|/files/|/dl/|attach)", re.I)),
    ("redirect", re.compile(r"(redirect|return|returnurl|next|goto|url=|dest=|callback|"
                             r"continue=|r=)", re.I)),
    ("debug", re.compile(r"(debug|trace|test|dev|staging|internal|/\.git|actuator|"
                          r"swagger|/api-docs|health|status|metrics)", re.I)),
    ("documentation", re.compile(r"(/docs|/doc/|swagger|openapi|redoc|/manual|/help|readme|"
                                  r"/api-docs)", re.I)),
    ("configuration", re.compile(r"(config|\.env|settings|setup|\.xml$|\.properties|"
                                  r"web\.config|\.git/config|backup|\.bak|\.old)", re.I)),
    ("javascript", re.compile(r"(\.js($|\?)|/js/|bundle|static/js)", re.I)),
    ("json", re.compile(r"(\.json($|\?)|content-type.*application/json|/json/)", re.I)),
    ("xml", re.compile(r"(\.xml($|\?)|/xml/|rss|sitemap)", re.I)),
    ("parameterized", re.compile(r"\?[^=]+=")),
]

# Parameter names worth manual review (never exploited automatically).
_INTERESTING_PARAMS = {
    "id", "uid", "user", "username", "email", "phone", "role", "admin", "isadmin",
    "token", "access_token", "apikey", "api_key", "secret", "password", "file",
    "path", "filename", "download", "url", "redirect", "next", "callback",
    "redirect_url", "return", "cmd", "command", "exec", "query", "search",
    "debug", "action", "upload", "dest", "target", "host", "sql", "order",
    "sort", "type", "lang", "import", "export",
}


def classify_endpoint(url: str) -> list[str]:
    """Return sorted list of interest classes for a URL."""
    if not url:
        return []
    u = url if "://" in url else "https://" + url
    parts = urlsplit(u)
    haystack = (parts.path or "") + "?" + (parts.query or "")
    classes = set()
    for name, pat in _RULES:
        if pat.search(haystack):
            classes.add(name)
    return sorted(classes)


def extract_params(url: str) -> list[tuple[str, str]]:
    parts = urlsplit(url if "://" in url else "https://" + url)
    return parse_qsl(parts.query, keep_blank_values=True)


def interesting_param_names(names: list[str]) -> set[str]:
    return {n for n in names if n.lower() in _INTERESTING_PARAMS}
