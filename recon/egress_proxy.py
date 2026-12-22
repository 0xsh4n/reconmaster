"""Phase 6 — scope-enforcing egress proxy for the Docker sandbox.

`recon/sandbox.py` refuses a script whose *text* references an out-of-scope host,
but a script that assembles a host at runtime (``"ex"+"ample.com"``, a base64
blob, a DNS trick) slips past that static gate and, on a normal bridge network,
can reach anywhere. This proxy closes that gap at the **network layer**: the
sandbox container is given no direct egress and is pointed at this proxy via
``HTTP(S)_PROXY``; the proxy checks the *actual* destination host of every
connection against the live assessment scope and refuses anything out of scope —
no matter how the script built the host.

It is a stdlib-only forward proxy (no new dependencies):

  * **HTTP** (absolute-URI requests) — the host is parsed from the request line,
    scope-checked, then the request is forwarded to the origin and the response
    relayed back (connections are closed after each exchange: simple, no pooling).
  * **HTTPS** (``CONNECT host:port``) — the host is scope-checked *before* any
    upstream socket is opened; allowed hosts get a raw bidirectional tunnel, so
    TLS stays end-to-end and the proxy never sees plaintext.

Every decision is recorded (host, allowed, reason, epoch) so the engine can show
"blocked N out-of-scope egress attempts". The scope test is injected
(``scope_check(host) -> (bool, reason)``) so the decision logic is pure and
unit-tested, and the whole proxy is exercised over real localhost sockets with no
Docker. ``decide`` and ``host_of`` are pure (no server, no Docker).
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, TCPServer
from typing import Callable
from urllib.parse import urlsplit

ScopeCheck = Callable[[str], "tuple[bool, str]"]

# Hosts the container may always reach (its own loopback). Everything else must
# be in assessment scope.
_ALWAYS_LOCAL = {"localhost", "127.0.0.1", "::1"}

_RELAY_BUF = 65536
_UPSTREAM_CONNECT_TIMEOUT = 15
_MAX_DECISIONS = 2000


def host_of(authority: str) -> str:
    """Bare lowercase host from ``host``, ``host:port`` or ``[v6]:port`` (no port)."""
    a = (authority or "").strip()
    if not a:
        return ""
    if a.startswith("["):                      # [::1]:443
        return a[1:a.index("]")].lower() if "]" in a else a.lower()
    # Split a trailing :port only (keep bare IPv6 without brackets intact).
    if a.count(":") == 1:
        a = a.split(":", 1)[0]
    return a.rstrip(".").lower()


def decide(host: str, scope_check: ScopeCheck | None) -> "tuple[bool, str]":
    """Decide whether the container may reach ``host``.

    Loopback is always allowed; with no scope check everything else is allowed
    (the proxy is then a plain forwarder). A scope check that raises is treated
    as *out of scope* (fail closed)."""
    h = host_of(host)
    if not h:
        return False, "empty host"
    if h in _ALWAYS_LOCAL:
        return True, "loopback"
    if scope_check is None:
        return True, "no scope restriction"
    try:
        ok, reason = scope_check(h)
    except Exception as exc:  # noqa: BLE001 - fail closed on scope errors
        return False, f"scope check error: {str(exc)[:120]}"
    return bool(ok), (reason or ("in scope" if ok else "out of scope"))


class _Server(ThreadingMixIn, TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    # Set by ScopeEgressProxy:
    scope_check: ScopeCheck | None = None
    record: Callable[[str, bool, str], None] | None = None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Keep the server quiet; decisions are recorded explicitly.
    def log_message(self, *a):  # noqa: D401, ANN001
        return

    # -- shared -------------------------------------------------------------
    def _refuse(self, host: str, reason: str) -> None:
        body = (f"egress blocked by assessment scope: {host} ({reason})\n").encode()
        self.send_response(403)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def _decide(self, host: str) -> bool:
        ok, reason = decide(host, self.server.scope_check)  # type: ignore[attr-defined]
        rec = getattr(self.server, "record", None)
        if rec:
            rec(host_of(host), ok, reason)
        if not ok:
            self._refuse(host_of(host), reason)
        return ok

    # -- HTTPS tunnel -------------------------------------------------------
    def do_CONNECT(self):  # noqa: N802
        host = host_of(self.path)
        if not self._decide(self.path):
            return
        try:
            port = int(self.path.rsplit(":", 1)[1]) if ":" in self.path else 443
        except ValueError:
            port = 443
        try:
            upstream = socket.create_connection((host, port), _UPSTREAM_CONNECT_TIMEOUT)
        except OSError as exc:
            self.send_error(502, f"cannot reach {host}: {str(exc)[:80]}")
            self.close_connection = True
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._relay(self.connection, upstream)

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        """Bidirectional raw byte relay until either side closes."""
        done = threading.Event()

        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while not done.is_set():
                    data = src.recv(_RELAY_BUF)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                done.set()

        t1 = threading.Thread(target=pump, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        t1.start(); t2.start()
        done.wait()
        for s in (upstream, client):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            upstream.close()
        except OSError:
            pass
        self.close_connection = True

    # -- plain HTTP forward -------------------------------------------------
    def _forward_http(self):
        parts = urlsplit(self.path)
        host = parts.hostname or ""
        if not self._decide(host):
            return
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        # Rebuild an origin-form request; force Connection: close (no pooling).
        lines = [f"{self.command} {path} HTTP/1.1"]
        sent_host = False
        for key, val in self.headers.items():
            kl = key.lower()
            if kl in ("proxy-connection", "connection", "keep-alive"):
                continue
            if kl == "host":
                sent_host = True
            lines.append(f"{key}: {val}")
        if not sent_host:
            lines.append(f"Host: {host}")
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "ignore")
        try:
            upstream = socket.create_connection((host, port), _UPSTREAM_CONNECT_TIMEOUT)
        except OSError as exc:
            self.send_error(502, f"cannot reach {host}: {str(exc)[:80]}")
            self.close_connection = True
            return
        try:
            upstream.sendall(head + body)
            while True:
                chunk = upstream.recv(_RELAY_BUF)
                if not chunk:
                    break
                self.wfile.write(chunk)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass
        self.close_connection = True

    # All non-CONNECT verbs forward the same way.
    do_GET = _forward_http
    do_POST = _forward_http
    do_PUT = _forward_http
    do_DELETE = _forward_http
    do_HEAD = _forward_http
    do_PATCH = _forward_http
    do_OPTIONS = _forward_http


class ScopeEgressProxy:
    """A running scope-enforcing forward proxy. Start it, point the sandbox at it
    with :meth:`container_env`, read :attr:`blocked`/:attr:`decisions` for audit."""

    def __init__(self, scope_check: ScopeCheck | None = None, *,
                 bind_host: str = "0.0.0.0", port: int = 0,
                 container_host: str = "host.docker.internal"):
        self.scope_check = scope_check
        self.bind_host = bind_host
        self.container_host = container_host
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.decisions: list[dict] = []
        self.allowed = 0
        self.blocked = 0
        self.port = port

    # -- audit sink ---------------------------------------------------------
    def _record(self, host: str, ok: bool, reason: str) -> None:
        with self._lock:
            if ok:
                self.allowed += 1
            else:
                self.blocked += 1
            self.decisions.append({"host": host, "allowed": bool(ok),
                                   "reason": reason, "ts": round(time.time(), 3)})
            if len(self.decisions) > _MAX_DECISIONS:
                del self.decisions[: len(self.decisions) - _MAX_DECISIONS]

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> "ScopeEgressProxy":
        if self._server is not None:
            return self
        srv = _Server((self.bind_host, self.port), _Handler)
        srv.scope_check = self.scope_check
        srv.record = self._record
        self.port = srv.server_address[1]
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.3},
                                        daemon=True, name="btx-egress-proxy")
        self._thread.start()
        return self

    def stop(self) -> None:
        srv, self._server = self._server, None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:  # noqa: BLE001 - best-effort teardown
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # -- sandbox wiring -----------------------------------------------------
    def proxy_url(self, *, for_container: bool = True) -> str:
        host = self.container_host if for_container else "127.0.0.1"
        return f"http://{host}:{self.port}"

    def container_env(self) -> dict[str, str]:
        """``HTTP(S)_PROXY`` env (upper+lower case) so a container routes all its
        HTTP/HTTPS egress through this proxy. ``NO_PROXY`` is empty so nothing is
        bypassed."""
        url = self.proxy_url(for_container=True)
        return {
            "HTTP_PROXY": url, "HTTPS_PROXY": url,
            "http_proxy": url, "https_proxy": url,
            "NO_PROXY": "", "no_proxy": "",
        }

    def stats(self) -> dict:
        with self._lock:
            return {"port": self.port, "allowed": self.allowed, "blocked": self.blocked,
                    "decisions": list(self.decisions[-50:])}


__all__ = ["ScopeEgressProxy", "decide", "host_of", "ScopeCheck"]
