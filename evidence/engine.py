"""Evidence capture and association.

Evidence is stored per finding and is reproducible: request/response metadata,
status, headers, matched content, scanner output, timestamps, and optionally a
path to a screenshot or external reference. Secrets are never stored here; the
redacting logger is used for any free-text captures.
"""
from __future__ import annotations

import json


def attach_raw(ctx, finding_id: int, raw_obj: dict, source: str) -> None:
    """Attach a scanner raw JSON object as evidence with matched content + headers."""
    content = raw_obj.get("response") or raw_obj.get("matched-at")
    headers = None
    if isinstance(raw_obj.get("http_request"), dict):
        headers = raw_obj["http_request"].get("headers")
    elif isinstance(raw_obj.get("response"), str):
        # crude: capture first headers block if present
        parts = raw_obj["response"].split("\r\n\r\n", 1)
        if len(parts) == 2 and parts[0] and "\r\n" in parts[0][:2000]:
            headers = parts[0]
    ctx.repo.add_evidence(
        finding_id,
        kind="scanner",
        content=content,
        status_code=raw_obj.get("response_status_code") or raw_obj.get("status"),
        headers_json=json.dumps(headers) if headers else None,
        source=source,
        path=raw_obj.get("template-id"),
    )


def attach_external(ctx, finding_id: int, path: str, note: str | None = None) -> None:
    """Attach a manual evidence reference (e.g. a screenshot file path)."""
    ctx.repo.add_evidence(finding_id, kind="screenshot" if _is_image(path) else "manual",
                          content=note, source="manual", path=path)


def _is_image(path: str) -> bool:
    return path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp"))
