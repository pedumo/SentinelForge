"""Well-known / sensitive-path probing stage.

Fetches a bounded, configurable list of discovery paths on in-scope hosts:
robots.txt, sitemap, security.txt, common API-doc paths, and known-sensitive
files. Responses are stored as probes (payload_category='wellknown') and
discovered URLs (sitemap/robots) are ingested into the URL inventory.

Like the httpx stage this is probing, not exploitation: results feed the
`misconfig` engine which decides whether anything is reportable.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from core.context import Context
from core.normalize import normalize_url
from hunting.client import HuntHTTP
from hunting.compare import body_sha256
from hunting.guard import authorize_request, ScopeDenied

_SITEMAP_URL = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>")
_ROBOTS_ALLOW = re.compile(r"(?i)^(allow|disallow|sitemap):\s*(\S+)")

INTERESTING_PROBE = {
    "/.git/config": "git_config", "/.env": "env_file", "/actuator": "actuator",
    "/actuator/env": "actuator_env", "/server-status": "server_status",
    "/openapi.json": "openapi", "/swagger.json": "swagger",
    "/swagger/index.html": "swagger", "/v2/api-docs": "swagger",
    "/v3/api-docs": "swagger", "/api/swagger.json": "swagger",
    "/graphql": "graphql",
}


def wellknown_stage(ctx: Context) -> str:
    from hunting.hermetic import hermetic, skip_reason
    if hermetic(ctx, "wellknown"):
        return skip_reason(ctx, "wellknown")
    if ctx.dry_run:
        ctx.logger.info("dry_run", stage="wellknown")
        return "dry_run"
    engine = ctx.ensure_engine()
    hosts = sorted({h for h in _in_scope_hosts(ctx, engine)})
    if not hosts:
        ctx.logger.info("wellknown_no_targets", program=ctx.program_name)
        return "wellknown_no_targets"

    paths = [p for p in ctx.config.wellknown.get("paths", []) if p]
    client = HuntHTTP(ctx, require_active=False)
    probed = 0
    stored_urls = 0
    for host in hosts:
        for path in paths:
            url = f"https://{host}{path}"
            try:
                authorize_request(ctx, url, require_active=False)
            except ScopeDenied:
                continue
            resp = client.get(url, follow_redirects=True)
            probed += 1
            if resp.error:
                continue
            category = INTERESTING_PROBE.get(path, "wellknown")
            ctx.repo.add_probe(
                ctx.program_id, url, method="GET", payload=path,
                payload_category="wellknown", baseline=False,
                status_code=resp.status_code, length=resp.body_bytes,
                body_sha256=body_sha256(resp.body),
                body_excerpt=resp.excerpt(1200),
                headers_json=_headers_json(resp), elapsed_ms=resp.elapsed_ms)
            if 200 <= resp.status_code < 400:
                if path == "/robots.txt":
                    stored_urls += _ingest_robots(ctx, resp.body, host)
                elif path == "/sitemap.xml":
                    stored_urls += _ingest_sitemap(ctx, resp.body, host)
                else:
                    ctx.repo.upsert_url(ctx.program_id, normalize_url(url),
                                        "wellknown", status_code=resp.status_code,
                                        content_type=resp.header("Content-Type"),
                                        is_interesting=category != "wellknown")
                    stored_urls += 1
    ctx.logger.info("wellknown_done", program=ctx.program_name, probed=probed,
                    stored=stored_urls)
    return f"wellknown_complete:{probed}:{stored_urls}"


def _in_scope_hosts(ctx: Context, engine) -> set[str]:
    hosts = set()
    for r in ctx.repo.conn.execute(
            "SELECT DISTINCT fqdn FROM subdomains WHERE program_id=?",
            (ctx.program_id,)):
        if engine.is_in_scope(r["fqdn"]):
            hosts.add(r["fqdn"])
    for r in ctx.repo.conn.execute(
            "SELECT DISTINCT hostname FROM hosts WHERE program_id=? AND hostname IS NOT NULL",
            (ctx.program_id,)):
        if engine.is_in_scope(r["hostname"]):
            hosts.add(r["hostname"])
    return hosts


def _ingest_robots(ctx: Context, body: str, host: str) -> int:
    n = 0
    for m in _ROBOTS_ALLOW.finditer(body):
        target = m.group(2)
        if not target.startswith(("http://", "https://")):
            continue
        if _host(target) != host:
            continue
        ctx.repo.upsert_url(ctx.program_id, normalize_url(target), "wellknown")
        n += 1
    return n


def _ingest_sitemap(ctx: Context, body: str, host: str) -> int:
    n = 0
    for m in _SITEMAP_URL.finditer(body):
        url = m.group(1).strip()
        if not url.startswith(("http://", "https://")):
            continue
        if _host(url) != host:
            continue
        ctx.repo.upsert_url(ctx.program_id, normalize_url(url), "wellknown")
        n += 1
    return n


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _headers_json(resp) -> str | None:
    import json
    try:
        return json.dumps({k: v for k, v in resp.headers.items()})
    except Exception:  # noqa: BLE001
        return None