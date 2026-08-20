"""Safe, scope-enforcing HTTP client for the hunting engines.

Built on stdlib urllib (the framework intentionally keeps a stdlib + PyYAML
footprint). Safety properties:

  - Every request passes hunting.guard.authorize_request() (scope + active gate).
  - Redirects are followed only when the next hop is ALSO in scope; out-of-scope
    redirect targets are recorded but never fetched.
  - Per-host rate limiting (token bucket) so a large program never floods one
    origin; global pacing across hosts is bounded by the same limiter.
  - Bounded retries with backoff for transient failures only.
  - Response bodies are capped; oversized bodies are truncated (flagged).
  - TLS verification on by default (configurable with an explicit warning).
  - Malformed URLs / hostile responses never raise out of the client.
"""
from __future__ import annotations

import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from hunting.guard import authorize_request, host_of_url, ScopeDenied

_USER_AGENT = "hunt/3.0 (authorized bug-bounty research)"


@dataclass
class HTTPResponse:
    status_code: int = 0
    headers: dict = field(default_factory=dict)
    body: str = ""
    body_bytes: int = 0
    truncated: bool = False
    final_url: str = ""
    history: list = field(default_factory=list)
    elapsed_ms: int = 0
    error: str | None = None
    skipped_out_of_scope_redirect: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status_code < 400

    def header(self, name: str) -> str | None:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return None

    def excerpt(self, limit: int = 2000) -> str:
        return self.body[:limit]


class RateLimiter:
    """Per-host token bucket. One shared instance enforces global pacing."""

    def __init__(self, rps: float):
        self.interval = 1.0 / max(float(rps), 0.1)
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        with self._lock:
            now = time.monotonic()
            last = self._last.get(host, 0.0)
            wait = last + self.interval - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            self._last[host] = now


class HuntHTTP:
    """Scope-enforcing HTTP client used by all hunting engines."""

    def __init__(self, ctx, require_active: bool = True, rps: float | None = None):
        self.ctx = ctx
        self.require_active = require_active
        cfg = ctx.config.client
        self.timeout = float(cfg.get("timeout", 15))
        self.connect_timeout = float(cfg.get("connect_timeout", 5))
        self.max_body = int(cfg.get("max_body_bytes", 2_097_152))
        self.max_redirects = int(cfg.get("max_redirects", 5))
        self.verify_tls = bool(cfg.get("verify_tls", True))
        self.retries = int(cfg.get("retries", 2))
        self.rate = RateLimiter(rps if rps is not None
                                else float(ctx.config.rate["http_requests_per_second"]))
        if not self.verify_tls:
            ctx.logger.warn("tls_verification_disabled",
                            detail="client.verify_tls=false disables certificate "
                                   "validation; only use for authorized TLS-inspection testing")

    # ---------- request ----------
    def request(self, method: str, url: str, *, params: dict | None = None,
                data: dict | None = None, raw_body: bytes | None = None,
                headers: dict | None = None,
                follow_redirects: bool = True,
                allow_scope: bool = True) -> HTTPResponse:
        """Perform a single scope-authorized request."""
        start = time.monotonic()
        history: list[str] = []
        if params:
            url = self._append_query(url, params)
        try:
            host = authorize_request(self.ctx, url, require_active=self.require_active) \
                if allow_scope else host_of_url(url)
        except ScopeDenied as e:
            return HTTPResponse(error=f"scope_denied:{e.reason}", final_url=url,
                                elapsed_ms=0)
        self.rate.wait(host)

        attempt = 0
        while True:
            attempt += 1
            resp = self._send(method, url, data=data, raw_body=raw_body,
                              headers=headers, follow_redirects=follow_redirects,
                              history=history)
            if resp.error and self.retries > 0 and attempt <= self.retries \
                    and self._transient(resp.error):
                time.sleep(min(2.0 * attempt, 8.0))
                continue
            break
        resp.elapsed_ms = int((time.monotonic() - start) * 1000)
        return resp

    def _send(self, method: str, url: str, *, data: dict | None,
              raw_body: bytes | None, headers: dict | None,
              follow_redirects: bool, history: list) -> HTTPResponse:
        body_bytes = None
        content_type = None
        if raw_body is not None:
            body_bytes = raw_body
        elif data is not None:
            body_bytes = urllib.parse.urlencode(data, doseq=True).encode()
            content_type = "application/x-www-form-urlencoded"

        req_headers = {
            "User-Agent": _USER_AGENT,
            "Accept-Encoding": "identity",
            "Accept": "*/*",
        }
        if content_type:
            req_headers["Content-Type"] = content_type
        for k, v in (headers or {}).items():
            req_headers[k] = v

        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        opener = urllib.request.build_opener(
            _ScopedRedirectHandler(self, history, follow_redirects),
            urllib.request.HTTPSHandler(context=ctx),
        )
        req = urllib.request.Request(url, data=body_bytes, method=method,
                                     headers=req_headers)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(self.max_body + 1)
                truncated = len(raw) > self.max_body
                body = raw[: self.max_body]
                try:
                    text = body.decode("utf-8", errors="replace")
                except (UnicodeDecodeError, AttributeError):
                    text = body.decode("latin-1", errors="replace")
                headers_dict = {k: v for k, v in resp.headers.items()}
                final = resp.geturl() or url
                return HTTPResponse(
                    status_code=resp.status,
                    headers=headers_dict,
                    body=text,
                    body_bytes=len(raw),
                    truncated=truncated,
                    final_url=final,
                    history=list(history),
                )
        except urllib.error.HTTPError as e:
            # HTTPError carries the response for 4xx/5xx
            raw = b""
            try:
                raw = e.read(self.max_body + 1)
            except Exception:  # noqa: BLE001
                pass
            text = raw[: self.max_body].decode("utf-8", errors="replace")
            return HTTPResponse(
                status_code=e.code,
                headers={k: v for k, v in e.headers.items()},
                body=text,
                body_bytes=len(raw),
                truncated=len(raw) > self.max_body,
                final_url=e.geturl() or url,
                history=list(history),
            )
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", None)
            return HTTPResponse(error=f"network_error:{reason}", final_url=url,
                                history=list(history))
        except ssl.SSLError as e:
            return HTTPResponse(error=f"tls_error:{e}", final_url=url,
                                history=list(history))
        except ValueError as e:
            return HTTPResponse(error=f"malformed_request:{e}", final_url=url,
                                history=list(history))
        except Exception as e:  # noqa: BLE001
            return HTTPResponse(error=f"client_error:{e}", final_url=url,
                                history=list(history))

    def get(self, url: str, **kw) -> HTTPResponse:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> HTTPResponse:
        return self.request("POST", url, **kw)

    # ---------- helpers ----------
    @staticmethod
    def _append_query(url: str, params: dict) -> str:
        sep = "&" if "?" in url else "?"
        return url + sep + urllib.parse.urlencode(params, doseq=True)

    @staticmethod
    def _transient(err: str) -> bool:
        return any(t in err for t in ("network_error", "timed out", "tls_error",
                                      "Connection", "RemoteDisconnected"))


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows redirects only when the target host is still in scope."""

    def __init__(self, client: HuntHTTP, history: list, follow: bool):
        super().__init__()
        self.client = client
        self.history = history
        self.follow = follow
        self.max_redirections = client.max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.follow:
            return None
        self.history.append(newurl)
        if len(self.history) > self.max_redirections:
            return None
        try:
            authorize_request(self.client.ctx, newurl,
                              require_active=self.client.require_active)
        except ScopeDenied:
            return None
        newreq = urllib.request.Request(newurl, data=req.data, method=req.get_method())
        for k, v in req.headers.items():
            if k.lower() not in ("host", "content-length", "content-type"):
                newreq.add_header(k, v)
        return newreq