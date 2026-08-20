"""JavaScript intelligence layer.

Discovers JS files (from crawl/historical URLs and script tags in collected
HTML), fetches them through the scope-enforcing client, and extracts:
  - API endpoints / hidden routes (fetch/axios/XHR/WebSocket string args)
  - parameter names
  - GraphQL references
  - cloud/storage URLs
  - source-map references
  - authentication endpoints
  - exposed secret-lookalike values (stored REDACTED only, never reported as
    vulnerabilities by themselves — they feed candidates/manual review)

Confidence-based classification; strings are never automatically reported as
vulnerabilities.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from core.context import Context
from core.normalize import normalize_url
from hunting.client import HuntHTTP
from hunting.compare import body_sha256
from hunting.guard import authorize_request, ScopeDenied
from logs.logger import redact

_JS_URL = re.compile(r"src\s*=\s*[\"']([^\"']+\.js(?:[?&#][^\"']*)?)[\"']")
_SRC_URL = re.compile(r"[\"'](https?://[^\"'\s<>]{6,})[\"']")
_SRC_REL = re.compile(r"[\"']((?:/|\.{1,2}/)[a-zA-Z0-9_\-./?=&%]{3,})[\"']")
_FETCH = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|delete|patch|request)|XMLHttpRequest|"
    r"WebSocket)\s*\(\s*[\"']([^\"']+)[\"']", re.I)
_QUERY_PARAM = re.compile(r"[?&]([a-zA-Z_][a-zA-Z0-9_]*)=[^&\s\"']*")
_SOURCEMAP = re.compile(r"//#\s*sourceMappingURL=([^\s]+)", re.I)
_GRAPHQL = re.compile(r"(?i)(graphql|gql|introspection)")
_CLOUD = re.compile(r"(?i)(s3://[a-z0-9.\-]+|storage\.googleapis\.com|"
                    r"[a-z0-9\-]+\.blob\.core\.windows\.net|"
                    r"[a-z0-9\-]+\.firebasestorage\.googleapis\.com|"
                    r"[a-z0-9\-]+\.cloudfront\.net)")

# secret-lookalike detectors: (name, pattern, confidence)
_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.95),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 0.9),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0.9),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}"), 0.9),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}"), 0.95),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 0.95),
    ("generic_secret", re.compile(r"[\"'](?:api[_-]?key|secret|token|password|"
                                  r"client[_-]?secret|authorization|access[_-]?key)"
                                  r"[\"']\s*:\s*[\"']([^\"']{8,})[\"']", re.I), 0.6),
]

_AUTH_MARKERS = ("login", "signin", "sign-in", "auth", "oauth", "token",
                 "refresh", "session", "logout", "password/reset")


def js_stage(ctx: Context) -> str:
    from hunting.hermetic import hermetic, skip_reason
    if hermetic(ctx, "js"):
        return skip_reason(ctx, "js")
    if ctx.dry_run:
        ctx.logger.info("dry_run", stage="js")
        return "dry_run"
    engine = ctx.ensure_engine()
    client = HuntHTTP(ctx, require_active=False)
    max_files = int(ctx.config.js.get("max_files", 500))
    max_bytes = int(ctx.config.js.get("max_file_bytes", 2_097_152))

    js_urls = _collect_js_urls(ctx, engine)
    fetched = 0
    analyzed = 0
    for url in js_urls:
        if fetched >= max_files:
            break
        if _state_done(ctx, "js", url):
            continue
        try:
            authorize_request(ctx, url, require_active=False)
        except ScopeDenied:
            continue
        resp = client.get(url, follow_redirects=True)
        fetched += 1
        if resp.error or not resp.body:
            _set_state(ctx, "js", url, "failed", {"status": resp.status_code})
            continue
        if resp.body_bytes > max_bytes:
            _set_state(ctx, "js", url, "skipped", {"reason": "too_large"})
            continue
        jfid = ctx.repo.upsert_js_file(
            ctx.program_id, normalize_url(resp.final_url or url), "crawl",
            status_code=resp.status_code, content_type=resp.header("Content-Type"),
            size=resp.body_bytes, body_sha256=body_sha256(resp.body))
        analyzed += _analyze_js(ctx, jfid, resp.body, url)
        ctx.repo.mark_js_analyzed(jfid)
        _set_state(ctx, "js", url, "done")

    ctx.logger.info("js_done", program=ctx.program_name, fetched=fetched,
                    analyzed=analyzed)
    return f"js_complete:{fetched}:{analyzed}"


def _collect_js_urls(ctx: Context, engine) -> list[str]:
    """JS URLs from the URL inventory + script tags found in collected HTML."""
    out: list[str] = []
    seen: set[str] = set()
    for u in ctx.repo.list_urls(ctx.program_id):
        url = u["url"]
        if not engine.is_in_scope(_host(url)):
            continue
        if _looks_js(url):
            if url not in seen:
                seen.add(url)
                out.append(url)
        if u["content_type"] and "html" in u["content_type"].lower():
            for m in _JS_URL.finditer(u["title"] or ""):
                pass  # title rarely holds scripts; real HTML comes from probes
    for p in ctx.repo.conn.execute(
            "SELECT url, body_excerpt FROM probes WHERE program_id=? AND "
            "payload_category='wellknown'", (ctx.program_id,)):
        body = p["body_excerpt"] or ""
        for m in _JS_URL.finditer(body):
            src = m.group(1)
            if not src.startswith(("http://", "https://")):
                continue
            if not engine.is_in_scope(_host(src)):
                continue
            if src not in seen:
                seen.add(src)
                out.append(src)
    return out


def _analyze_js(ctx: Context, jfid: int, body: str, origin_url: str) -> int:
    n = 0
    for m in _SRC_URL.finditer(body):
        val = m.group(1)
        kind, conf = _classify_string(val)
        if kind and _relevant(val):
            ctx.repo.add_js_endpoint(ctx.program_id, jfid, val, kind,
                                     context=_context_of(body, m.start()), confidence=conf)
            n += 1
    for m in _FETCH.finditer(body):
        val = m.group(1)
        if val.startswith(("http://", "https://", "/", "./", "../")) or _looks_js(val):
            ctx.repo.add_js_endpoint(ctx.program_id, jfid, val, "endpoint",
                                     context=_context_of(body, m.start()), confidence=0.7)
            n += 1
    for m in _SRC_REL.finditer(body):
        val = m.group(1)
        if "/api/" in val or "/v1/" in val or "/v2/" in val or val.startswith("/graphql"):
            ctx.repo.add_js_endpoint(ctx.program_id, jfid, val, "endpoint",
                                     context=_context_of(body, m.start()), confidence=0.6)
            n += 1
    for m in _QUERY_PARAM.finditer(body):
        ctx.repo.add_js_endpoint(ctx.program_id, jfid, m.group(1), "param",
                                 context="query-string", confidence=0.4)
        n += 1
    for m in _SOURCEMAP.finditer(body):
        ctx.repo.add_js_endpoint(ctx.program_id, jfid, m.group(1), "sourcemap",
                                 context="sourceMappingURL", confidence=0.8)
        n += 1
    for m in _CLOUD.finditer(body):
        ctx.repo.add_js_endpoint(ctx.program_id, jfid, m.group(0), "cloud",
                                 context=_context_of(body, m.start()), confidence=0.75)
        n += 1
    for m in _GRAPHQL.finditer(body):
        ctx.repo.add_js_endpoint(ctx.program_id, jfid, m.group(0), "graphql",
                                 context=_context_of(body, m.start()), confidence=0.6)
        n += 1
    for m in _SRC_URL.finditer(body):
        val = m.group(1)
        if any(mk in val.lower() for mk in _AUTH_MARKERS):
            ctx.repo.add_js_endpoint(ctx.program_id, jfid, val, "auth",
                                     context=_context_of(body, m.start()), confidence=0.55)
            n += 1
    n += _extract_secrets(ctx, jfid, body)
    return n


def _extract_secrets(ctx: Context, jfid: int, body: str) -> int:
    n = 0
    for name, pat, conf in _SECRET_PATTERNS:
        for m in pat.finditer(body):
            raw = m.group(0)
            if name == "generic_secret" and m.groups():
                raw = m.group(1)
            redacted = redact(raw)
            ctx.repo.add_js_secret(ctx.program_id, jfid, name,
                                   redacted[:200], conf,
                                   evidence=_context_of(body, m.start())[:300])
            n += 1
    return n


def _classify_string(val: str) -> tuple[str | None, float]:
    v = val.lower()
    if "graphql" in v or "gql" in v:
        return "graphql", 0.8
    if v.startswith(("s3://", "storage.googleapis", "blob.core.windows",
                     "firebasestorage", "cloudfront")):
        return "cloud", 0.85
    if any(mk in v for mk in _AUTH_MARKERS):
        return "auth", 0.6
    if "/api/" in v or "/v1/" in v or "/v2/" in v or "/v3/" in v:
        return "endpoint", 0.7
    if v.startswith("ws://") or v.startswith("wss://"):
        return "websocket", 0.7
    return None, 0.0


def _relevant(val: str) -> bool:
    return any(k in val.lower() for k in ("api", "graphql", "oauth", "token",
                                          "s3", "storage", "cloud", "ws://",
                                          "wss://", "auth", "login"))


def _context_of(body: str, pos: int, radius: int = 60) -> str:
    start = max(0, pos - radius)
    return body[start:pos + radius].replace("\n", " ")


def _looks_js(url: str) -> bool:
    path = urlsplit(url if "://" in url else "https://" + url).path.lower()
    return path.endswith(".js") or "/js/" in path or "bundle" in path or ".min.js" in path


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _state_done(ctx: Context, item_type: str, key: str) -> bool:
    row = ctx.repo.get_hunt_state(ctx.program_id, item_type, key)
    return bool(row and row["status"] == "done")


def _set_state(ctx: Context, item_type: str, key: str, status: str, data=None) -> None:
    ctx.repo.set_hunt_state(ctx.program_id, item_type, key, status, data)