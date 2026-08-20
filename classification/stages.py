"""Classification and parameter-intelligence stages.

These operate on already-recorded URLs and are purely analytical (no network I/O).
"""
from __future__ import annotations

from collections import defaultdict

from classification.classifier import (classify_endpoint, extract_params,
                                       interesting_param_names)
from core.context import Context


def classify_stage(ctx: Context) -> str:
    urls = ctx.repo.list_urls(ctx.program_id)
    flagged = 0
    for u in urls:
        classes = classify_endpoint(u["url"])
        if classes:
            ctx.repo.mark_url_interesting(u["id"])
            flagged += 1
    return f"classify_complete:{flagged}/{len(urls)}"


def params_stage(ctx: Context) -> str:
    urls = ctx.repo.list_urls(ctx.program_id)
    total_params = 0
    interesting_total = 0
    for u in urls:
        params = extract_params(u["url"])
        names = [p[0] for p in params]
        interesting = interesting_param_names(names)
        for name, value in params:
            ctx.repo.add_parameter(u["id"], name, value,
                                   interesting=(name.lower() in interesting))
            total_params += 1
        interesting_total += len(interesting)
    return f"params_complete:{total_params}:{interesting_total}"


def report_interesting_params(ctx: Context, top: int = 40) -> list[dict]:
    """Group parameters by name across hosts (analytical, no network)."""
    rows = ctx.repo.list_parameters(ctx.program_id)
    groups: dict[str, dict] = defaultdict(lambda: {"hosts": set(), "urls": 0, "interesting": False})
    for r in rows:
        name = r["name"]
        host = _host_of(r["url"])
        g = groups[name]
        g["hosts"].add(host)
        g["urls"] += 1
        if r["interesting"]:
            g["interesting"] = True
    ranked = sorted(groups.items(), key=lambda kv: (-len(kv[1]["hosts"]), -kv[1]["urls"]))
    out = []
    for name, g in ranked[:top]:
        out.append({
            "name": name, "hosts": sorted(g["hosts"]), "url_count": g["urls"],
            "interesting": g["interesting"],
        })
    return out


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url if "://" in url else "https://" + url).netloc or "").lower()
