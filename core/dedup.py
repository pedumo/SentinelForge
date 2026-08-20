"""Strong finding fingerprints.

The old scheme was sha256(url + template_id), which was unstable (matched URLs
change between runs and carry per-run noise) and not specific enough (it ignored
host/endpoint/parameter/finding-type, so two distinct vuln types on one endpoint
with different templates could collide if templates were renamed).

Design: fingerprint = SHA256 of a normalized, ordered tuple:
    program | asset-host | port | endpoint-path | parameter | template-id | finding-type

Normalization:
  - host is lowercase, stripped of scheme/port and trailing dot.
  - endpoint is the path only, collapsed to lowercase, with repeated slashes and
    query ordering normalized.
  - a finding with no template but a finding-type still gets a stable fingerprint.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from core.normalize import normalize_host_for_match, extract_params

_MULTI_SLASH = re.compile(r"/{2,}")


def _endpoint_from_url(url: str) -> str:
    if not url:
        return ""
    u = url if "://" in url else "https://" + url
    parts = urlsplit(u)
    path = _MULTI_SLASH.sub("/", parts.path or "/")
    return path.rstrip("/").lower() or "/"


def _host_from_url(url: str) -> str:
    if not url:
        return ""
    u = url if "://" in url else "https://" + url
    netloc = urlsplit(u).netloc
    return normalize_host_for_match(netloc)


def _port_from_url(url: str) -> str:
    if not url:
        return ""
    u = url if "://" in url else "https://" + url
    parts = urlsplit(u)
    if parts.port:
        return str(parts.port)
    return "443" if parts.scheme == "https" else "80"


def _parameter_from_url(url: str) -> str:
    params = extract_params(url)
    if not params:
        return ""
    # use the first parameter name deterministically, case-insensitively
    return sorted(p[0].lower() for p in params)[0]


def finding_fingerprint(*, program: str = "", url: str | None = None,
                        host: str | None = None, port: str | None = None,
                        endpoint: str | None = None, parameter: str | None = None,
                        template_id: str = "", finding_type: str = "") -> str:
    host_v = (normalize_host_for_match(host) if host else _host_from_url(url or ""))
    port_v = port or (_port_from_url(url) if url else "")
    endpoint_v = endpoint or (_endpoint_from_url(url) if url else "")
    param_v = (parameter or _parameter_from_url(url or "") or "").lower()
    template = (template_id or "").strip().lower()
    ftype = (finding_type or "").strip().lower()
    prog = (program or "").strip().lower()
    key = "|".join([prog, host_v, port_v, endpoint_v, param_v, template, ftype])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
