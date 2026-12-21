"""Engine-handler OAST integration test:  python -m eval._oob_handler_selftest

Stands up a mock SSRF-vulnerable server (it fetches any http:// value in its query
string), points the real AutonomousExecutor._cap_oob_probe at it, and proves the
handler mints a canary, injects it, fires in-scope, and confirms blind SSRF from
the real callback. No model, no Docker, no budget.
"""

from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import oast  # noqa: E402
from recon.autonomous_engine import AutonomousExecutor  # noqa: E402

_n = 0


def check(label, cond):
    global _n
    _n += 1
    if not cond:
        raise AssertionError(f"FAIL: {label}")


class _VulnHandler(BaseHTTPRequestHandler):
    """Deliberately fetches any http:// URL found in its query — a blind SSRF."""
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query, keep_blank_values=True)
        for vals in q.values():
            for v in vals:
                if isinstance(v, str) and v.startswith("http://"):
                    try:
                        requests.get(v, timeout=3)
                    except Exception:
                        pass
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        return


class _Scope:
    def is_host_in_scope(self, url):
        return (True, "")


class _Exec:
    scope = _Scope()
    verify_ssl = False
    timeout = 8.0

    def __init__(self):
        self.session = requests.Session()


def run() -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    vport = srv.server_address[1]
    try:
        vuln_url = f"http://127.0.0.1:{vport}/fetch?url=seed"
        data = AutonomousExecutor._cap_oob_probe(_Exec(), {"urls": [vuln_url], "wait": 4.0})
        oob = data.get("oob") or {}
        check("handler injected canaries", oob.get("injection_points", 0) >= 1)
        check("handler fired requests", oob.get("sent", 0) >= 1)
        check("blind SSRF confirmed by callback", oob.get("confirmed") is True)
        check("hit correlated to the 'url' param",
              any(h.get("where") == "url" for h in oob.get("hits") or []))

        # Negative control: a non-vulnerable target yields no interaction.
        data2 = AutonomousExecutor._cap_oob_probe(
            _Exec(), {"urls": [f"http://127.0.0.1:{vport}/noecho?q=1"], "wait": 1.0})
        # /noecho has no param in the SSRF list, so nothing is even injected.
        check("no injection on a non-SSRF param", (data2.get("oob") or {}).get("confirmed") is False)
    finally:
        srv.shutdown()
        oast.shutdown_shared()

    print(f"oob-handler self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
