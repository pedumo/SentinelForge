"""SSRF verification engine.

Detection is driven by the CallbackServer: the engine asks the target to fetch
a tokenized URL under our control. An observed hit is deterministic evidence.

  - If a reachable listen host is configured, the listener records hits and a
    verified verdict is produced.
  - If only a public base URL is configured (target reachable, we cannot
    observe), the engine stores the callback URL as evidence and returns
    needs_review (operator must confirm in their own logs).
  - Without any callback configuration the engine never fabricates evidence and
    only produces candidates for manual review.
"""
from __future__ import annotations

import secrets
import time

from hunting.callback import CallbackServer, is_listenable_host
from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW, SKIPPED

# parameters the engine is willing to test (in addition to priority mapping)
_SSRF_PARAMS = ("url", "uri", "endpoint", "callback", "callback_url", "webhook",
                "redirect", "image", "img", "fetch", "proxy", "destination",
                "dest", "target", "host", "link", "return", "next", "load",
                "path", "file_url", "src", "source", "remote")


class SSRFEngine(BaseEngine):
    name = "ssrf"
    severity = "high"

    def __init__(self, ctx):
        super().__init__(ctx)
        cfg = self.ctx.config.engines.get("ssrf", {})
        self.listen_host = cfg.get("listen_host", "127.0.0.1")
        self.listen_port = int(cfg.get("listen_port", 0))
        self.public_base = (cfg.get("public_base") or "").rstrip("/")
        self._server: CallbackServer | None = None

    def start(self):
        if is_listenable_host(self.listen_host):
            self._server = CallbackServer(self.listen_host, self.listen_port)
            self._server.start()
            self.ctx.logger.info("ssrf_callback_listening", host=self.listen_host,
                                 port=self._server.port)
        return self

    def stop(self):
        if self._server:
            self._server.stop()
            self._server = None

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        param = candidate["parameter"]
        if not param:
            return Verdict(FALSE_POSITIVE, 0.0, ["no parameter"])
        if param.lower() not in _SSRF_PARAMS:
            return Verdict(SKIPPED, 0.0,
                           [f"param {param!r} not an SSRF surface"])

        callback_url = None
        token = secrets.token_hex(8)
        if self._server:
            callback_url = f"{self._server.base_url}/c/{token}"
        elif self.public_base:
            callback_url = f"{self.public_base}/c/{token}"
        else:
            return Verdict(NEEDS_REVIEW, 0.2,
                           ["no SSRF callback listener configured; manual "
                            "verification required"])

        payloads = [callback_url]
        # http://127.0.0.1 as secondary probe when the listener is loopback
        if self._server and self._server.port:
            payloads.append(f"http://127.0.0.1:{self._server.port}/c/{token}")
        if "://" not in callback_url:
            payloads.append(callback_url.replace("http://", "").replace("https://", ""))

        observed = None
        for payload in payloads:
            resp = self.send("GET", url, params={param: payload}, candidate=candidate,
                             payload=payload, category="ssrf_callback")
            if resp.error:
                continue
            time.sleep(0.3)  # bounded wait for the callback round trip
            if self._server:
                hit = self._server.hit_for(token)
                if hit:
                    observed = hit
                    break

        if observed:
            verdict = Verdict(
                VERIFIED, 0.95,
                [f"target fetched our controlled URL; callback observed for "
                 f"param {param!r}"],
                severity="high",
                title="Server-Side Request Forgery",
                description=(f"Parameter {param!r} caused the server to issue a "
                             f"request to attacker-controlled URL {callback_url}."),
                impact="Server may reach internal services, metadata endpoints, or "
                       "other internal hosts.",
                remediation="Validate and allowlist destination hosts; deny private/"
                            "loopback/link-local ranges server-side.",
                references=["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict

        return Verdict(NEEDS_REVIEW, 0.25,
                       [f"callback URL sent ({callback_url}); no hit observed",
                        "confirm manually in server/edge logs"])

    def candidates(self):
        rows = super().candidates()
        return [c for c in rows if (c["parameter"] or "").lower() in _SSRF_PARAMS]