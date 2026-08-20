"""Response comparison utilities used by the verification engines.

All engines compare *controlled baselines* with *modified requests*. These
helpers make the comparisons deterministic and auditable.
"""
from __future__ import annotations

import difflib
import hashlib
import re

from hunting.client import HTTPResponse


def body_sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()


def text_similarity(a: str, b: str, window: int = 2048) -> float:
    """Similarity in [0,1] between two response bodies (truncated window)."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    a = a[:window]
    b = b[:window]
    return difflib.SequenceMatcher(None, a, b).ratio()


def structural_similarity(a: HTTPResponse, b: HTTPResponse) -> float:
    """Combine status/length/sha/text similarity into one comparable score."""
    if a.status_code == b.status_code:
        status = 1.0
    else:
        status = 0.0
    if a.body_bytes == b.body_bytes:
        length = 1.0
    else:
        length = min(a.body_bytes, b.body_bytes) / max(a.body_bytes, 1)
    return 0.4 * status + 0.2 * length + 0.4 * text_similarity(a.body, b.body)


def matches_pattern(body: str, patterns: list[re.Pattern]) -> list[str]:
    """Return the names of patterns found in the body (empty list if none)."""
    hits = []
    for pat in patterns:
        if pat.search(body):
            hits.append(pat.pattern[:60])
    return hits


def response_signature(resp: HTTPResponse) -> tuple:
    return (resp.status_code, resp.body_bytes, body_sha256(resp.body))