"""Controlled SSRF verification listener.

A bounded local HTTP listener that records hits keyed by a per-payload token.
The SSRF engine asks the target to fetch `http://<listen>/c/<token>`; if the
target is vulnerable the listener observes the hit and the engine has
deterministic evidence. If the operator configured a public base URL that the
target can reach but we cannot observe, verification falls back to manual
confirmation (the engine never fabricates).

Only starts listening when the engine is enabled; bound to localhost by default
so it never exposes an unauthenticated port beyond the testing host.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    hits: list = []  # set per-server instance via closure

    def do_GET(self):  # noqa: N802
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):  # noqa: N802
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def _record(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, 4096)).decode("utf-8", "replace") \
                if length else ""
        except Exception:  # noqa: BLE001
            body = ""
        entry = {
            "token": self.path.split("/c/")[-1] if "/c/" in self.path else self.path,
            "path": self.path,
            "headers": dict(self.headers),
            "body": body[:500],
        }
        self.server.hits.append(entry)  # type: ignore[attr-defined]

    def log_message(self, *a):  # silence
        pass


class CallbackServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self.hits: list[dict] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        if self._server is not None:
            return self.base_url
        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._server.hits = self.hits  # shared list
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self.base_url

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def hit_for(self, token: str) -> dict | None:
        for h in self.hits:
            if h["token"] == token:
                return h
        return None

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def is_listenable_host(host: str) -> bool:
    """True when a listener on `host` is actually reachable by the framework."""
    return host in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or host.startswith("10.") \
        or host.startswith("192.168.") or host.startswith("172.")