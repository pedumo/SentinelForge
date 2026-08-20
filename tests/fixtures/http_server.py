"""Local threaded HTTP fixture server for hermetic engine/client tests.

Binds 127.0.0.1 (operator-controlled, loopback-only). Tests add a scope rule
of type 'ip' for 127.0.0.1 so the hunting client authorizes these requests.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "Fixture/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    # ---------- helpers ----------
    def _query(self):
        return parse_qs(urlsplit(self.path).query, keep_blank_values=True)

    def _send(self, code: int, body: str | bytes, headers: dict | None = None,
              ctype: str = "text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---------- routes ----------
    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(200, "<html><head><title>Fixture App</title></head>"
                                   "<body>index</body></html>",
                              {"X-Powered-By": "PHP/8.2"})
        if path == "/ok":
            return self._send(200, "<html><body>hello world</body></html>")
        if path == "/redirect-in":
            return self._send(302, "", {"Location": "/ok"})
        if path == "/redirect-out":
            return self._send(302, "", {"Location": "http://192.0.2.1/evil"})
        if path == "/sqlite-bool":
            return self._sqlite_bool()
        if path == "/sqlite-time":
            return self._sqlite_time()
        if path == "/error-sqli":
            return self._error_sqli()
        if path == "/plain":
            return self._send(200, "plain text response body")
        if path == "/cors":
            return self._cors()
        if path == "/.git/config":
            if getattr(self.server, "serve_sensitive", True):
                return self._send(200, "[core]\n\trepositoryformatversion = 0\n"
                                        "\tfilemode = true\n")
            return self._send(404, "not found")
        if path == "/.env":
            if getattr(self.server, "serve_sensitive", True):
                return self._send(200, "DATABASE_URL=postgres://u:p@db:5432/app\n"
                                        "SECRET_KEY=dev-only-value\n")
            return self._send(404, "not found")
        if path == "/trace":
            return self._send(200, "Stack trace:\n  at app.main(App.java:42)\n"
                                    "java.lang.NullPointerException\n")
        if path == "/lfi-passwd":
            return self._lfi_passwd()
        if path == "/redirect-reflect":
            return self._redirect_reflect()
        if path == "/slow":
            time.sleep(2.5)
            return self._send(200, "slow response")
        return self._send(404, "not found")

    # ---------- behaviors ----------
    def _sqlite_bool(self):
        q = self._query()
        val = (q.get("id") or [""])[0]
        if "AND 1=2" in val or "1=2" in val:
            return self._send(200, "", ctype="text/html")
        if "AND 1=1" in val or "1=1" in val:
            return self._send(200, "<html><body>row id 1</body></html>", ctype="text/html")
        return self._send(200, "<html><body>row id 1</body></html>", ctype="text/html")

    def _sqlite_time(self):
        q = self._query()
        val = (q.get("id") or [""])[0]
        if "SLEEP" in val or "RANDOMBLOB" in val:
            time.sleep(2.2)
        return self._send(200, "<html><body>ok</body></html>", ctype="text/html")

    def _error_sqli(self):
        q = self._query()
        val = (q.get("id") or [""])[0]
        if "'" in val or '"' in val:
            return self._send(500, "SQLite3::SQLException: near \"'\": syntax error",
                              ctype="text/plain")
        return self._send(200, "ok", ctype="text/plain")

    def _cors(self):
        origin = self.headers.get("Origin")
        if origin == "https://hunt-test.invalid":
            return self._send(200, '{"ok":true}',
                              {"Access-Control-Allow-Origin": origin,
                               "Access-Control-Allow-Credentials": "true"},
                              ctype="application/json")
        return self._send(200, '{"ok":true}', ctype="application/json")

    def _lfi_passwd(self):
        q = self._query()
        val = (q.get("file") or [""])[0]
        if "passwd" in val:
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n"
                                   "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        return self._send(200, "<html>page</html>", ctype="text/html")

    def _redirect_reflect(self):
        q = self._query()
        val = (q.get("url") or [""])[0]
        if "huntredirect" in val:
            return self._send(302, "", {"Location": val})
        return self._send(200, "ok")


def make_http_server(serve_sensitive: bool = True) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.serve_sensitive = serve_sensitive
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def base_url(server: ThreadingHTTPServer) -> str:
    host, port = server.server_address
    return f"http://{host}:{port}"


def stop_http_server(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()