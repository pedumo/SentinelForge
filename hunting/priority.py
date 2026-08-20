"""Candidate prioritization.

Not every parameter deserves equal effort. Scoring factors:
  - parameter-name weight per vulnerability class (SQLi, SSRF, LFI, IDOR, ...)
  - endpoint class (api/admin/auth are more sensitive than static assets)
  - technology influence (framework-specific attack surface)
  - source (historical URLs are often more interesting than fresh crawls)
  - uniqueness (params seen on few hosts are more valuable than ubiquitous ones)
  - learned intelligence: repeated false positives reduce priority; repeated
    anomalies escalate it.

The result is a priority in [0, 1] plus a confidence and a human-readable reason.
"""
from __future__ import annotations

# param name -> (vuln classes with individual weights)
_PARAM_CLASSES: dict[str, dict[str, float]] = {
    "url": {"ssrf": 0.95, "open_redirect": 0.9},
    "redirect": {"open_redirect": 0.9, "ssrf": 0.7},
    "next": {"open_redirect": 0.9, "ssrf": 0.6},
    "return": {"open_redirect": 0.85},
    "returnurl": {"open_redirect": 0.9},
    "callback": {"open_redirect": 0.85, "ssrf": 0.8},
    "callback_url": {"open_redirect": 0.9, "ssrf": 0.85},
    "redirect_url": {"open_redirect": 0.95},
    "dest": {"open_redirect": 0.85, "ssrf": 0.7},
    "destination": {"open_redirect": 0.85},
    "target": {"ssrf": 0.85, "open_redirect": 0.5},
    "host": {"ssrf": 0.8},
    "uri": {"ssrf": 0.7},
    "endpoint": {"ssrf": 0.6},
    "webhook": {"ssrf": 0.9},
    "fetch": {"ssrf": 0.9},
    "proxy": {"ssrf": 0.85},
    "file": {"lfi": 0.9, "open_redirect": 0.2},
    "path": {"lfi": 0.85},
    "filename": {"lfi": 0.85},
    "download": {"lfi": 0.8},
    "template": {"lfi": 0.75},
    "page": {"lfi": 0.6},
    "include": {"lfi": 0.8},
    "id": {"idor": 0.8, "sqli": 0.7},
    "uid": {"idor": 0.85, "sqli": 0.6},
    "user": {"idor": 0.7},
    "user_id": {"idor": 0.85},
    "account": {"idor": 0.7},
    "email": {"idor": 0.6, "sqli": 0.3},
    "phone": {"idor": 0.6},
    "order": {"sqli": 0.7},
    "sort": {"sqli": 0.65},
    "q": {"sqli": 0.55, "xss": 0.5},
    "query": {"sqli": 0.55, "xss": 0.5},
    "search": {"sqli": 0.5, "xss": 0.5},
    "keyword": {"xss": 0.5},
    "name": {"xss": 0.4, "sqli": 0.3},
    "title": {"xss": 0.4},
    "message": {"xss": 0.45},
    "comment": {"xss": 0.45},
    "lang": {"lfi": 0.55},
    "cmd": {"sqli": 0.4, "xss": 0.4},
    "action": {"sqli": 0.3},
    "code": {"sqli": 0.4},
}

_ENDPOINT_BONUS = {
    "api": 0.15,
    "graphql": 0.1,
    "authentication": 0.1,
    "admin": 0.1,
    "upload": 0.05,
    "download": 0.05,
}

_TECH_PRIORITY = {
    "wordpress": {"sqli": 0.05, "xss": 0.05, "lfi": 0.05},
    "joomla": {"sqli": 0.05, "lfi": 0.05},
    "drupal": {"sqli": 0.05, "lfi": 0.05},
    "laravel": {"sqli": 0.05},
    "django": {"sqli": 0.05},
    "graphql": {"sqli": 0.1, "xss": 0.05},
}

_LEARNED_FP_PENALTY = 0.6   # learned false-positive history: cut priority hard
_LEARNED_ANOMALY_BONUS = 0.2


def classes_for_param(param: str) -> dict[str, float]:
    return _PARAM_CLASSES.get((param or "").lower(), {})


def score_candidate(ctx, url_row: dict, param: str, vuln_class: str,
                    endpoint_classes: list[str] | None = None,
                    tech_names: list[str] | None = None,
                    seen_hosts: int = 1) -> tuple[float, float, str]:
    """Return (priority, confidence, reason) for one candidate."""
    pname = (param or "").lower()
    weights = _PARAM_CLASSES.get(pname, {})
    base = weights.get(vuln_class, 0.0)
    if base <= 0:
        return 0.0, 0.0, f"param {param!r} not interesting for {vuln_class}"

    endpoint_classes = endpoint_classes or []
    tech_names = [t.lower() for t in (tech_names or [])]

    score = base
    reasons = [f"param_name:{pname}->{vuln_class}"]
    for cls in endpoint_classes:
        if cls in _ENDPOINT_BONUS:
            score += _ENDPOINT_BONUS[cls]
            reasons.append(f"endpoint:{cls}")
    for t in tech_names:
        if t in _TECH_PRIORITY and vuln_class in _TECH_PRIORITY[t]:
            score += _TECH_PRIORITY[t][vuln_class]
            reasons.append(f"tech:{t}")

    source = ""
    try:
        source = (url_row.get("source") or "").lower()
    except AttributeError:
        source = (url_row["source"] or "").lower()
    if source == "historical":
        score += 0.05
        reasons.append("historical")
    elif source == "httpx":
        score += 0.02

    # uniqueness: params that appear across many hosts are less specific
    if seen_hosts >= 1:
        uniqueness = max(0.0, 1.0 - 0.1 * (seen_hosts - 1))
        score += 0.05 * uniqueness

    # adaptive learning
    learned = ctx.repo.get_learned(ctx.program_id, _learned_key(url_row, param, vuln_class))
    if learned:
        if learned["signal"] == "false_positive" and learned["score"] <= -_LEARNED_FP_PENALTY:
            return 0.0, 0.0, "learned false_positive history"
        if learned["signal"] == "anomaly" and learned["score"] >= _LEARNED_ANOMALY_BONUS:
            score += min(0.3, learned["score"])
            reasons.append("learned anomaly")

    score = min(score, 1.0)
    confidence = round(0.3 + 0.4 * score, 3)
    return round(score, 3), confidence, "; ".join(reasons)


def _learned_key(url_row: dict, param: str, vuln_class: str) -> str:
    from urllib.parse import urlsplit
    host = (urlsplit(url_row["url"]).netloc or "").lower()
    return f"{host}|{url_row['url'][:300]}|{param}|{vuln_class}"