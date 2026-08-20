"""Safe localhost integration tests.

These prove the framework never actively tests out-of-scope/localhost assets, and
that the subprocess runner works against a real, locally-served endpoint (without
ever sending traffic from the framework itself toward localhost as a target).
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scope.engine import ScopeEngine, UNKNOWN, IN_SCOPE
from scanning.gate import require_active, ActiveDenied
from tests.helpers import build_context


class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def local_server():
    server = HTTPServer(("127.0.0.1", 0), _H)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.1)
    yield f"http://127.0.0.1:{port}/"
    server.shutdown()
    server.server_close()


def test_localhost_is_out_of_scope_for_domain_program():
    # Program scope is example.com -> localhost / loopback IP is never authorized.
    e = ScopeEngine(1, [
        {"rule_type": "domain", "pattern": "example.com", "excluded": False},
    ])
    assert e.classify("127.0.0.1") == UNKNOWN
    assert e.classify("localhost") == UNKNOWN
    assert e.classify("127.0.0.1") != IN_SCOPE


def test_loopback_refused_by_active_gate(local_server, tmp_path, tmp_config):
    c, conn = build_context(tmp_path, tmp_config, allow_active=True)
    from urllib.parse import urlsplit
    host = urlsplit(local_server).hostname  # 127.0.0.1
    with pytest.raises(ActiveDenied):
        require_active(c, host)
    conn.close()


def test_framework_tool_runner_executes_real_subprocess(tmp_path, tmp_config):
    """Sanity: ToolRunner executes a real command (not a stub) correctly."""
    from tools.runner import ToolRunner
    from logs.logger import HuntLogger
    runner = ToolRunner(HuntLogger(level="WARNING"), timeout=30)
    res = runner.run(["python3", "-c", "print('framework-ok')"])
    assert res.ok
    assert "framework-ok" in res.stdout
