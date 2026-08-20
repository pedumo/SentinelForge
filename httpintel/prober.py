"""Pure-Python HTTP prober: httpx-free live-host probing.

Probes in-scope hosts for live web services using the scope-authorized
hunting client (no external binary required). Used automatically when httpx
is not installed; httpx remains the richer path when present (tech detection,
TLS grab, CDN detection).

Every request goes through hunting.guard.authorize_request() — probing is
PASSIVE (require_active=False), so it runs in default passive hunts.
"""
from __future__ import annotations

import concurrent.futures
import html
import re
import socket
from dataclasses import dataclass, field

from core.context import Context
from core.normalize import normalize_domain, normalize_url
from hunting.client import HuntHTTP

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_MAX_TITLE_BYTES = 262144
_HEADER_TECH_KEYS = ("server", "x-powered-by", "x-aspnet-version",
                     "x-generator", "x-drupal-cache")


@dataclass
class ProbeResult:
    url: str
    host: str
    status_code: int | None = None
    content_type: str | None = None
    title: str | None = None
    ip: str | None = None
    techs: list[str] = field(default_factory=list)
    error: str | None = None


def _extract_title(body) -> str | None:
    if not body:
        return None
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    m = _TITLE_RE.search(body[:_MAX_TITLE_BYTES])
    if not m:
        return None
    title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()
    return title[:200] or None


def _techs_from_headers(headers: dict) -> list[str]:
    out: list[str] = []
    for key in _HEADER_TECH_KEYS:
        val = (headers.get(key) or "").strip()
        if val:
            out.append(val)
    seen: set[str] = set()
    return [t for t in out if not (t.lower() in seen or seen.add(t.lower()))]


def probe_host(ctx: Context, client: HuntHTTP, host: str) -> ProbeResult | None:
    """Probe one host: https first, fall back to http. Scope-enforced."""
    host_n = normalize_domain(host) or host
    if not host_n:
        return None
    ip = None
    try:
        ip = socket.gethostbyname(host_n)
    except OSError:
        pass
    best: ProbeResult | None = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        resp = client.request("GET", url, follow_redirects=True)
        if resp.error:
            if "scope_denied" in (resp.error or ""):
                return None
            continue
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = (resp.body or "")[: _MAX_TITLE_BYTES]
        title = _extract_title(body) if resp.status_code is not None else None
        techs = _techs_from_headers(headers)
        if headers.get("server"):
            techs.insert(0, headers["server"].strip())
        techs = list(dict.fromkeys(techs))
        best = ProbeResult(
            url=resp.final_url or url, host=host_n,
            status_code=resp.status_code, content_type=headers.get("content-type"),
            title=title, ip=ip, techs=techs,
        )
        if resp.status_code is not None and resp.status_code < 400:
            break
    return best


def probe_program(ctx: Context, hosts: list[str]) -> list[ProbeResult]:
    """Probe all hosts concurrently (bounded by config http_threads)."""
    client = HuntHTTP(ctx, require_active=False)
    results: list[ProbeResult] = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, int(ctx.config.concurrency["http_threads"]))) as ex:
        futs = {ex.submit(probe_host, ctx, client, h): h for h in hosts}
        for fut in concurrent.futures.as_completed(futs):
            try:
                res = fut.result()
            except Exception:  # noqa: BLE001
                continue
            if res is not None:
                results.append(res)
    return results


def store_probes(ctx: Context, results: list[ProbeResult]) -> int:
    """Persist probe results exactly like the httpx path (hosts/urls/techs)."""
    engine = ctx.ensure_engine()
    stored = 0
    for pr in results:
        host = normalize_domain(pr.host)
        if not host or not engine.is_in_scope(host):
            continue
        host_id = ctx.repo.upsert_host(ctx.program_id, host, pr.ip)
        asset_id = ctx.repo.upsert_asset(ctx.program_id, host, "subdomain", "prober")
        norm = normalize_url(pr.url)
        ctx.repo.upsert_url(ctx.program_id, norm, "prober", asset_id=asset_id,
                            host_id=host_id, status_code=pr.status_code,
                            content_type=pr.content_type, title=pr.title)
        for t in pr.techs:
            ctx.repo.add_technology(ctx.program_id, t, None, "prober",
                                    host_id=host_id)
        stored += 1
    return stored