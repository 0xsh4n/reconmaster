"""Native out-of-band application-security testing (OAST) listener.

Blind vulnerabilities — blind SSRF, blind SQLi, some RCE/XXE/SSTI, blind XSS —
produce no visible change in the response. The only proof is the target reaching
out to a server *we* control. ``recon/oob.py`` builds markered payloads and
correlates interactions, but it depended on an interactsh process in the Docker
toolbox — which is off in the eval path and, running inside the container, cannot
reach a loopback lab target. This module is a self-hosted, stdlib-only HTTP canary
that runs IN-PROCESS on the host, so a loopback target can actually reach it and a
real interaction becomes machine-checkable proof (``recon/oracles.py`` treats an
OAST hit as the strongest tier).

  * :class:`OASTListener` — a threaded HTTP server bound locally. ``mint()`` issues
    a unique token + payload URL; every inbound request is recorded and correlated
    back to its token (from the path, Host header, or anywhere the token appears).
  * :func:`get_shared_listener` — a lazily-started process-wide singleton so one
    assessment reuses a single canary.

Reachability: a loopback lab target (127.0.0.1) can reach a 127.0.0.1 listener. A
hosted/remote target cannot reach the tester's localhost without a public address
or tunnel (``OAST_PUBLIC_HOST``); when it can't, ``oob_probe`` simply records no
hit and confirms nothing — never a crash, never a false positive. DNS-based OAST
(for resolvers that never make the HTTP call) is a later addition; HTTP covers the
server-side-fetch classes the lab plants.

Only ever point payloads at assets you are authorized to test.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Header values we never store verbatim (a canary callback can echo auth back).
_REDACT_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key"}


def _redact_headers(headers) -> dict:
    out = {}
    for k in headers.keys():
        v = "REDACTED" if k.lower() in _REDACT_HEADERS else headers.get(k)
        out[k] = v
    return out


class _Handler(BaseHTTPRequestHandler):
    # The listener instance is attached to the server as ``.listener``.
    protocol_version = "HTTP/1.1"

    def _record(self):
        try:
            self.server.listener._record(self)  # type: ignore[attr-defined]
        except Exception:
            pass
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    # Every verb a fetcher might use maps to the same recorder.
    do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = do_DELETE = _record

    def log_message(self, *a):  # silence the default stderr logging
        return


class OASTListener:
    """A local HTTP canary: mint tokens, record and correlate interactions."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0,
                 public_host: str | None = None):
        self.host = host
        self.port = port
        # A routable address a non-loopback target could reach, if configured.
        self.public_host = public_host or os.environ.get("OAST_PUBLIC_HOST") or None
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._tokens: dict[str, dict] = {}     # token -> {label, created}
        self._interactions: list[dict] = []    # recorded inbound requests
        self.started = False

    # ----------------------------------------------------------- lifecycle
    def start(self) -> "OASTListener":
        if self.started:
            return self
        srv = ThreadingHTTPServer((self.host, 0 if self.port == 0 else self.port), _Handler)
        srv.listener = self  # type: ignore[attr-defined]
        srv.daemon_threads = True
        self._server = srv
        self.port = srv.server_address[1]
        self._thread = threading.Thread(target=srv.serve_forever, name="oast-listener", daemon=True)
        self._thread.start()
        self.started = True
        return self

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
        self.started = False

    # ------------------------------------------------------------- tokens
    @property
    def callback_host(self) -> str:
        """Host:port a target should call back to (public if configured)."""
        if self.public_host:
            return self.public_host
        return f"{self.host}:{self.port}"

    def mint(self, label: str = "") -> tuple[str, str]:
        """Return ``(token, payload_url)`` for one injection point."""
        token = secrets.token_hex(6)
        with self._lock:
            self._tokens[token] = {"label": label, "created": time.time()}
        url = f"http://{self.callback_host}/{token}"
        return token, url

    # ------------------------------------------------------- interactions
    def _record(self, handler: _Handler) -> None:
        raw_path = handler.path or "/"
        host_hdr = handler.headers.get("Host", "")
        blob = f"{raw_path} {host_hdr}".lower()
        matched = None
        with self._lock:
            for tok in self._tokens:
                if tok in blob:
                    matched = tok
                    break
            self._interactions.append({
                "token": matched,
                "method": handler.command,
                "path": raw_path,
                "host": host_hdr,
                "headers": _redact_headers(handler.headers),
                "remote": handler.client_address[0] if handler.client_address else "",
                "protocol": "http",
                "timestamp": time.time(),
            })

    def hits(self, token: str | None = None) -> list[dict]:
        with self._lock:
            if token is None:
                return list(self._interactions)
            return [i for i in self._interactions if i.get("token") == token]

    def poll(self, tokens: list[str], *, wait: float = 0.0, interval: float = 0.25) -> list[dict]:
        """Return interactions whose token is in ``tokens``, waiting up to ``wait`` s."""
        want = set(tokens or [])
        deadline = time.time() + max(0.0, wait)
        while True:
            with self._lock:
                hits = [i for i in self._interactions if i.get("token") in want]
            if hits or time.time() >= deadline:
                return hits
            time.sleep(interval)


# ----------------------------------------------------- process-wide singleton
_SHARED: OASTListener | None = None
_SHARED_LOCK = threading.RLock()


def get_shared_listener(host: str = "127.0.0.1") -> OASTListener:
    """Lazily start and return one listener for the whole process."""
    global _SHARED
    with _SHARED_LOCK:
        if _SHARED is None or not _SHARED.started:
            _SHARED = OASTListener(host=host).start()
        return _SHARED


def shutdown_shared() -> None:
    global _SHARED
    with _SHARED_LOCK:
        if _SHARED is not None:
            _SHARED.stop()
            _SHARED = None


def correlate(targets: list[dict], interactions: list[dict]) -> list[dict]:
    """Match recorded interactions back to the injection descriptor that caused
    them, by token. ``targets`` are oob-style descriptors carrying ``marker`` (the
    token) + ``vector``/``param``/``header``/``origin_url``."""
    by_tok = {t.get("marker"): t for t in (targets or []) if t.get("marker")}
    out = []
    for i in interactions or []:
        t = by_tok.get(i.get("token"))
        if not t:
            continue
        out.append({
            "token": i.get("token"),
            "vector": t.get("vector"),
            "where": t.get("param") or t.get("header"),
            "origin_url": t.get("origin_url"),
            "protocol": i.get("protocol"),
            "method": i.get("method"),
            "remote_address": i.get("remote"),
            "timestamp": i.get("timestamp"),
        })
    return out
