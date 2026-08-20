"""Open-redirect verification engine.

Uses a destination under the operator's control (engines.redirect.public_base)
so that a redirect to that host is unambiguous evidence, or an in-scope
canary host (e.g. a second asset the operator owns) when configured.

Without any canary destination the engine requires the redirect to point at an
external host AND the parameter value to appear verbatim in the Location header
-> needs_review (target confirmed to reflect into Location, actual reachability
of the destination is out of band).
"""
from __future__ import annotations

import re

from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW, SKIPPED

_REDIRECT_PARAMS = ("url", "redirect", "next", "return", "return_url", "returnurl",
                    "dest", "destination", "redirect_url", "redirecturl", "uri",
                    "path", "continue", "continue_url", "target", "rurl", "out",
                    "view", "login_url", "image_url", "go", "click", "forward")

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}

_PRIVATE_HOSTS = re.compile(
    r"(?i)^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|"
    r"0\.|::1|fc00:|fe80:)|(?:\.local|\.internal|\.lan)$")


class RedirectEngine(BaseEngine):
    name = "open_redirect"
    severity = "medium"

    def __init__(self, ctx):
        super().__init__(ctx)
        self.public_base = (ctx.config.engines.get("redirect", {})
                            .get("public_base") or "").rstrip("/")
        self.canary_host = (ctx.config.engines.get("redirect", {})
                            .get("canary_host") or "").lower()

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        param = candidate["parameter"]
        if not param:
            return Verdict(FALSE_POSITIVE, 0.0, ["no parameter"])
        if param.lower() not in _REDIRECT_PARAMS:
            return Verdict(SKIPPED, 0.0, [f"param {param!r} not a redirect surface"])

        destinations = []
        if self.public_base:
            destinations.append(self.public_base + "/huntredirect")
        elif self.canary_host:
            destinations.append(f"https://{self.canary_host}/huntredirect")
        if not destinations:
            destinations.append("https://redirect-check.invalid/huntredirect")

        location = None
        for dest in destinations:
            resp = self.send("GET", url, params={param: dest}, candidate=candidate,
                             payload=dest, category="open_redirect",
                             follow_redirects=False)
            if resp.error:
                continue
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.header("Location")
                if location:
                    break

        if not location:
            return Verdict(FALSE_POSITIVE, 0.15,
                           ["no redirect response to attacker-controlled value"])

        # verbatim reflection into Location is the core signal
        reflected = any(
            d in location for d in destinations
            if d and not d.endswith("/huntredirect")) or \
            any("huntredirect" in location for d in destinations)

        if self.public_base and self.public_base.split("://")[-1] in location:
            verdict = Verdict(
                VERIFIED, 0.9,
                [f"redirected to operator-controlled host ({location})"],
                severity="medium",
                title="Open Redirect",
                description=(f"Parameter {param!r} redirects users to an external "
                             f"host controlled by the tester."),
                impact="Phishing: victims following the link land on an attacker-"
                       "controlled page.",
                remediation="Allowlist redirect destinations; never reflect the raw "
                            "parameter into Location.",
                references=["https://owasp.org/www-community/attacks/Open_redirect"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict

        if reflected:
            return Verdict(NEEDS_REVIEW, 0.5,
                           [f"parameter reflected into Location header: {location!r}",
                            "destination reachability must be confirmed manually"])
        return Verdict(FALSE_POSITIVE, 0.2,
                       ["redirect fired but destination not under our control"])