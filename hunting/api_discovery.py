"""API security discovery.

Detects REST/OpenAPI/Swagger/GraphQL surfaces:
  - fetches common API-doc paths on in-scope hosts (config-driven)
  - parses OpenAPI/Swagger JSON into api_endpoints (methods, params, auth)
  - probes GraphQL endpoints with an introspection query (bounded)
  - ingests endpoints extracted by the JS layer

Everything here is discovery/probing (like the httpx stage); attack-candidate
generation happens in the `candidates` stage.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from core.context import Context
from core.normalize import normalize_url
from hunting.client import HuntHTTP
from hunting.guard import authorize_request, ScopeDenied

COMMON_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/index.html", "/swagger/index.yaml",
    "/v2/api-docs", "/v3/api-docs", "/api/swagger.json", "/api/openapi.json",
    "/api-docs", "/api/docs", "/docs.json",
]


def api_stage(ctx: Context) -> str:
    from hunting.hermetic import hermetic, skip_reason
    if hermetic(ctx, "api"):
        return skip_reason(ctx, "api")
    if ctx.dry_run:
        ctx.logger.info("dry_run", stage="api")
        return "dry_run"
    engine = ctx.ensure_engine()
    client = HuntHTTP(ctx, require_active=False)
    hosts = _in_scope_hosts(ctx, engine)

    docs = 0
    parsed = 0
    graphql_endpoints = set()
    for host in hosts:
        if ctx.config.api.get("try_common_paths", True):
            for path in COMMON_DOC_PATHS:
                url = f"https://{host}{path}"
                try:
                    authorize_request(ctx, url, require_active=False)
                except ScopeDenied:
                    continue
                resp = client.get(url, follow_redirects=True)
                docs += 1
                if resp.error or resp.status_code >= 400:
                    continue
                ct = (resp.header("Content-Type") or "").lower()
                if "json" in ct or path.endswith(".json"):
                    parsed += _parse_openapi(ctx, resp.body, url, source="openapi")
                elif path.endswith(".yaml") or path.endswith(".yml"):
                    parsed += _parse_openapi_yaml(ctx, resp.body, url)

        # GraphQL endpoints already known from URLs/probes
        for gurl in _graphql_candidates(ctx, engine, host):
            if gurl in graphql_endpoints:
                continue
            graphql_endpoints.add(gurl)
            try:
                authorize_request(ctx, gurl, require_active=False)
            except ScopeDenied:
                continue
            resp = client.get(gurl)
            if resp.error or resp.status_code >= 400:
                continue
            ctx.repo.upsert_api_endpoint(ctx.program_id, "POST", _path(gurl),
                                         source="graphql", url_id=_url_id(ctx, gurl))
            if ctx.config.api.get("graphql_introspection", True) and \
                    ("json" in (resp.header("Content-Type") or "").lower() or
                     resp.status_code == 200):
                intro = client.post(gurl, raw_body=b'{"query":"{__schema{types{name}}}"}',
                                    headers={"Content-Type": "application/json"})
                if intro.ok and "__schema" in intro.body:
                    ctx.repo.upsert_api_endpoint(ctx.program_id, "POST", _path(gurl),
                                                 source="graphql",
                                                 params={"query": "introspection"},
                                                 auth_required=False)
                    parsed += 1

    # Ingest JS-extracted endpoints into the API map
    for row in ctx.repo.conn.execute(
            "SELECT DISTINCT value, kind FROM js_endpoints WHERE program_id=? AND "
            "kind IN ('endpoint','auth')", (ctx.program_id,)):
        val = row["value"]
        if not val.startswith(("/", "http://", "https://")):
            continue
        host = _host_of(val)
        if host and not engine.is_in_scope(host):
            continue
        ctx.repo.upsert_api_endpoint(ctx.program_id, "GET", _path(val),
                                     source="extracted")
        parsed += 1

    ctx.logger.info("api_done", program=ctx.program_name, docs=docs, parsed=parsed)
    return f"api_complete:{docs}:{parsed}"


def _parse_openapi(ctx: Context, body: str, url: str, source: str) -> int:
    try:
        spec = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return 0
    if not isinstance(spec, dict) or "paths" not in spec:
        return 0
    n = 0
    server = _openapi_server(spec, url)
    for path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            method = method.upper()
            if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS",
                              "HEAD"):
                continue
            if not isinstance(op, dict):
                continue
            params = {}
            for p in (op.get("parameters") or []):
                if isinstance(p, dict) and p.get("name"):
                    params[str(p["name"])] = str(p.get("in", ""))
            auth = bool(op.get("security") or op.get("x-auth") or
                        (spec.get("security") and not op.get("security", [])))
            ctx.repo.upsert_api_endpoint(
                ctx.program_id, method, path, source=source, params=params,
                content_type=_content_types(op), auth_required=auth,
                url_id=_url_id(ctx, _join(server, path)))
            n += 1
    return n


def _parse_openapi_yaml(ctx: Context, body: str, url: str) -> int:
    try:
        import yaml
        spec = yaml.safe_load(body)
    except Exception:  # noqa: BLE001
        return 0
    if not isinstance(spec, dict) or "paths" not in spec:
        return 0
    return _parse_openapi(ctx, json.dumps(spec), url, source="openapi")


def _openapi_server(spec: dict, url: str) -> str:
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        s = servers[0].get("url")
        if s and isinstance(s, str) and "://" in s:
            return s.rstrip("/")
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _join(base: str, path: str) -> str:
    if base and path.startswith("/"):
        return base + path
    return (base or "") + path


def _content_types(op: dict) -> str | None:
    try:
        cs = op.get("consumes") or op.get("requestBody", {}).get("content", {})
        if isinstance(cs, dict):
            return ",".join(cs.keys())[:200]
        if isinstance(cs, list):
            return ",".join(str(c) for c in cs)[:200]
    except Exception:  # noqa: BLE001
        return None
    return None


def _graphql_candidates(ctx: Context, engine, host: str) -> list[str]:
    out = []
    for u in ctx.repo.list_urls(ctx.program_id):
        url = u["url"]
        try:
            h = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if h != host or not engine.is_in_scope(host):
            continue
        if "graphql" in url.lower() or "gql" in url.lower():
            out.append(url)
    out.append(f"https://{host}/graphql")
    return list(dict.fromkeys(out))


def _in_scope_hosts(ctx: Context, engine) -> set[str]:
    hosts = set()
    for r in ctx.repo.conn.execute(
            "SELECT DISTINCT fqdn FROM subdomains WHERE program_id=?",
            (ctx.program_id,)):
        if engine.is_in_scope(r["fqdn"]):
            hosts.add(r["fqdn"])
    return hosts


def _path(url: str) -> str:
    try:
        return urlsplit(url if "://" in url else "https://" + url).path or "/"
    except ValueError:
        return "/"


def _host_of(val: str) -> str:
    try:
        return (urlsplit(val if "://" in val else "https://" + val).hostname or "").lower()
    except ValueError:
        return ""


def _url_id(ctx: Context, url: str) -> int | None:
    row = ctx.repo.conn.execute(
        "SELECT id FROM urls WHERE program_id=? AND url=?",
        (ctx.program_id, normalize_url(url)),
    ).fetchone()
    return row["id"] if row else None