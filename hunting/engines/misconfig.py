"""Server misconfiguration / information disclosure verification.

Pattern-based checks against in-scope hosts:
  - server/software banners in headers (identifies version info leakage)
  - stack traces / debug pages (ASP.NET, Java, PHP, Python, Rails)
  - .git/config disclosure, .env disclosure, directory listing
  - actuator endpoints (Spring Boot health/env/beans)
  - verbose error pages containing exception text

Verified findings are limited to objectively demonstrable disclosure; anything
subjective becomes needs_review.
"""
from __future__ import annotations

import re

from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW

_GIT_CONFIG_MARK = re.compile(r"\[core\][\s\S]{0,200}repositoryformatversion")
_ENV_MARK = re.compile(r"(?i)(?:DB_|DATABASE_URL|AWS_|SECRET_KEY|API_KEY|"
                       r"PASSWORD)\s*=")
_TRACE_MARKS = [
    (re.compile(r"Stack trace:|at [a-z_][\w.]*\.[A-Za-z_]\w*\(.*\)\s*$", re.M),
     "stack trace"),
    (re.compile(r"(?i)exception in thread|uncaught exception|"
                r"java\.lang\.\w+Exception|System\.Web\.HttpUnhandledException|"
                r"Fatal error: Uncaught"), "exception text"),
    (re.compile(r"(?i)Traceback \(most recent call last\)|raise\s+\w+Error"), "python traceback"),
    (re.compile(r"(?i)rails\.|app/views/|app/controllers/|actiondispatch"), "rails error page"),
    (re.compile(r"(?i)laravel(?: debug| exception)?|Whoops, looks like something went wrong"),
     "laravel debug"),
    (re.compile(r"(?i)undefined index|warning:\s+\w+\(\)|deprecated:"), "php warning"),
]
_LISTING_MARKS = [
    re.compile(r"<title>Index of /[^<]*</title>", re.I),
    re.compile(r"Parent Directory</a>"),
]
_ACTUATOR_PATHS = ("/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
                   "/actuator/mappings", "/actuator/configprops")
_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                   "x-generator", "x-vercel-id")

_BANNER_IMPORTANT = re.compile(
    r"(?i)(spring|tomcat|jetty|nginx|apache|iis|express|rails|php/|asp\.net|"
    r"openresty|gunicorn|uvicorn|fastapi|node\.js|werkzeug)")


class MisconfigEngine(BaseEngine):
    name = "misconfig"
    severity = "medium"

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        findings = []
        resp = self.send("GET", url, candidate=candidate, category="misconfig_base")
        if resp.error or resp.status_code == 0:
            return Verdict(SKIPPED, 0.0, ["request failed"])

        # sensitive-path probes run against the origin root, not the endpoint
        origin = _origin(url)

        # 1) headers/banners
        banner_hits = []
        for h in _BANNER_HEADERS:
            v = resp.header(h)
            if v and _BANNER_IMPORTANT.search(v):
                banner_hits.append(f"{h}: {v[:80]}")
        if banner_hits:
            findings.append(("server_banner", 0.55, banner_hits))

        # 2) stack traces / debug pages
        for pat, label in _TRACE_MARKS:
            if pat.search(resp.body):
                findings.append(("debug_page", 0.85, [f"{label} present in response"]))
                break

        # 3) .git / .env disclosure (origin root)
        for path, mark, label in (("/.git/config", _GIT_CONFIG_MARK, ".git/config"),
                                  ("/.env", _ENV_MARK, ".env")):
            r = self.send("GET", origin + path, candidate=candidate,
                          category="misconfig_disclosure")
            if r.error or r.status_code in (404, 403) or r.status_code == 0:
                continue
            if mark.search(r.body):
                findings.append(("sensitive_file", 0.9,
                                 [f"{label} disclosed ({r.body_bytes} bytes)"]))

        # 4) directory listing
        if any(m.search(resp.body) for m in _LISTING_MARKS):
            findings.append(("directory_listing", 0.8,
                             ["directory listing enabled"]))

        # 5) actuator endpoints (origin root)
        for act in _ACTUATOR_PATHS:
            r = self.send("GET", origin + act, candidate=candidate,
                          category="misconfig_actuator")
            if r.error or r.status_code >= 400 or r.status_code == 0:
                continue
            if "{" in r.body[:200]:
                findings.append(("actuator", 0.8,
                                 [f"{act} exposed (HTTP {r.status_code})"]))
                break

        if not findings:
            return Verdict(FALSE_POSITIVE, 0.1,
                           ["no banner, trace, sensitive-file, listing or actuator "
                            "signal"])

        strongest = max(findings, key=lambda f: f[1])
        reasons = [h for _, _, hits in findings for h in hits]
        verified = [f for f in findings if f[1] >= 0.8]
        if verified:
            verdict = Verdict(
                VERIFIED, strongest[1], reasons,
                severity="medium",
                title="Information Disclosure / Misconfiguration",
                description=" ".join(reasons),
                impact="Disclosed configuration, source, or debug data aids "
                       "further exploitation.",
                remediation="Remove debug endpoints; block .git/.env access; "
                            "suppress server banners; disable directory listing.",
                references=["https://owasp.org/www-project-web-security-testing-guide/"
                            "v41/4-Web_Application_Security_Testing/01-Information_Gathering/"
                            "02-Fingerprint_Web_Server"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict
        return Verdict(NEEDS_REVIEW, strongest[1], reasons)


def _origin(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}"
    except ValueError:
        return url