"""Candidate generation stage (analytical, no network I/O).

Turns the URL/parameter/API/JS inventory into a ranked list of vulnerability
candidates. Everything here is pure analysis; verification happens in the
`verify` stage which is gated by the active-testing authorization model.
"""
from __future__ import annotations

from collections import defaultdict

from classification.classifier import classify_endpoint
from core.context import Context
from hunting.priority import score_candidate, _learned_key

# class -> default reason/engine
_KNOWN_CLASSES = ("sqli", "xss", "ssrf", "lfi", "open_redirect", "idor", "cors",
                  "misconfig", "auth")


def candidates_stage(ctx: Context) -> str:
    urls = ctx.repo.list_urls(ctx.program_id)
    params = defaultdict(list)  # url_id -> [(name, value)]
    for p in ctx.repo.list_parameters(ctx.program_id):
        params[p["url_id"]].append((p["name"], p["value"]))

    # param-name -> set(hosts) for uniqueness scoring
    param_hosts: dict[str, set] = defaultdict(set)
    url_by_id = {u["id"]: u for u in urls}
    for u in urls:
        for name, _ in params.get(u["id"], []):
            from urllib.parse import urlsplit
            param_hosts[name.lower()].add((urlsplit(u["url"]).netloc or "").lower())

    tech_names = _tech_names(ctx)
    max_params = int(ctx.config.candidates.get("max_params_per_url", 10))
    max_total = int(ctx.config.candidates.get("max_per_program", 3000))
    api_rows = ctx.repo.list_api_endpoints(ctx.program_id)

    created = 0
    for u in urls:
        url_id = u["id"]
        url = u["url"]
        classes = classify_endpoint(url)
        interesting_params = params.get(url_id, [])[:max_params]
        host = _host_of(url)
        for name, value in interesting_params:
            for vuln_class, weight in _classes_for(name, classes).items():
                if not _engine_enabled(ctx, vuln_class):
                    continue
                seen = len(param_hosts.get(name.lower(), {host}))
                priority, confidence, reason = score_candidate(
                    ctx, u, name, vuln_class, endpoint_classes=classes,
                    tech_names=tech_names, seen_hosts=seen)
                if priority <= 0:
                    continue
                ctx.repo.upsert_candidate(
                    ctx.program_id, host, vuln_class, priority, confidence,
                    reason, endpoint=_endpoint(url), parameter=name,
                    payload=value, url_id=url_id)
                created += 1

    # API endpoints with object identifiers -> IDOR candidates (no identities
    # required yet; the engine refuses to test without them).
    for a in api_rows:
        if _engine_enabled(ctx, "idor") and _idorish(a["path"]):
            params_map = _api_params(a)
            for pname in params_map:
                ctx.repo.upsert_candidate(
                    ctx.program_id, _host_of(a["path"]), "idor",
                    _idor_priority(pname), 0.4, "api object identifier",
                    endpoint=_endpoint(a["path"]), parameter=pname,
                    url_id=a["url_id"])
                created += 1

    # CORS candidates: one per distinct host (verified per URL later).
    if _engine_enabled(ctx, "cors"):
        seen_hosts = set()
        for u in urls:
            h = _host_of(u["url"])
            if h in seen_hosts:
                continue
            seen_hosts.add(h)
            ctx.repo.upsert_candidate(
                ctx.program_id, h, "cors", 0.6, 0.5, "cors policy check",
                endpoint=_endpoint(u["url"]), url_id=u["id"])
            created += 1

    # Misconfiguration candidates: hosts with interesting well-known probes.
    if _engine_enabled(ctx, "misconfig"):
        seen_hosts = set()
        for p in ctx.repo.conn.execute(
                "SELECT DISTINCT url FROM probes WHERE program_id=? AND "
                "payload_category='wellknown'", (ctx.program_id,)):
            h = _host_of(p["url"])
            if h in seen_hosts:
                continue
            seen_hosts.add(h)
            ctx.repo.upsert_candidate(
                ctx.program_id, h, "misconfig", 0.5, 0.4,
                "well-known/sensitive path probe", endpoint="/", url_id=None)
            created += 1

    ctx.logger.info("candidates_generated", program=ctx.program_name, count=created)
    return f"candidates_complete:{created}"


def _classes_for(param: str, endpoint_classes: list[str]) -> dict[str, float]:
    from hunting.priority import classes_for_param
    out = dict(classes_for_param(param))
    # XSS is plausible on any textual param of an HTML endpoint
    if "xss" not in out:
        out["xss"] = 0.25
    # SQLi on api/parameterized endpoints gets a baseline
    if "sqli" not in out and _parameterized(endpoint_classes):
        out["sqli"] = 0.2
    return {k: v for k, v in out.items() if v > 0}


def _parameterized(classes: list[str]) -> bool:
    return "api" in classes or "parameterized" in classes


def _engine_enabled(ctx: Context, vuln_class: str) -> bool:
    cfg = ctx.config.engines.get(vuln_class, {})
    return bool(cfg.get("enabled", True))


def _tech_names(ctx: Context) -> list[str]:
    rows = ctx.repo.conn.execute(
        "SELECT DISTINCT name FROM technologies WHERE program_id=?", (ctx.program_id,))
    return [r["name"] for r in rows]


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url if "://" in url else "https://" + url).netloc or "").lower()


def _endpoint(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return urlsplit(url if "://" in url else "https://" + url).path or "/"
    except ValueError:
        return "/"


_IDOR_MARKERS = ("id", "uid", "user", "email", "account", "profile", "order",
                 "invoice", "document", "file_id", "resource", "slug")


def _idorish(path: str) -> bool:
    p = path.lower()
    return any(f"/{m}" in p or f"{{{m}}}" in p for m in _IDOR_MARKERS)


def _idor_priority(pname: str) -> float:
    return 0.75 if pname.lower() in ("id", "uid", "user_id") else 0.5


def _api_params(a) -> list[str]:
    import json
    try:
        d = json.loads(a["params_json"] or "{}")
    except json.JSONDecodeError:
        return []
    return list(d) if isinstance(d, dict) else []