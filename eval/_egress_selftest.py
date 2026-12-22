"""Self-test for recon.egress_proxy + its sandbox wiring.

The point of the egress proxy is the gap recon/sandbox.py's static text gate
cannot close: a script that builds an out-of-scope host at RUNTIME. These tests
prove the proxy makes the scope decision on the ACTUAL destination of a live
connection, over real localhost sockets (no Docker), and that the sandbox injects
the proxy into the container's environment.

Sections:
  A. pure host_of / decide (loopback, no-scope, in/out of scope, fail-closed)
  B. live HTTP forward — in-scope (loopback) reaches the origin
  C. live HTTP forward — out-of-scope host refused 403 (origin never contacted)
  D. live HTTPS CONNECT — in-scope tunnel relays raw bytes end to end
  E. live HTTPS CONNECT — out-of-scope host refused 403 (no tunnel)
  F. sandbox build_run_argv / run inject the proxy env (backward-compatible)
"""

from __future__ import annotations

import socket
import sys
import threading

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import egress_proxy as ep   # noqa: E402
from recon import sandbox              # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# --- tiny localhost servers (raw sockets, no deps) -------------------------
def _serve(handler) -> tuple[int, threading.Event]:
    """Start a 1-connection-at-a-time raw TCP server; return (port, stop)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port, stop


def _http_origin(conn):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = conn.recv(4096)
            if not d:
                break
            buf += d
        body = b"OK-ORIGIN"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                     % (len(body), body))
    finally:
        conn.close()


def _echo(conn):
    try:
        while True:
            d = conn.recv(4096)
            if not d:
                break
            conn.sendall(d)
    finally:
        conn.close()


def _recv_until_eof(sock) -> bytes:
    out = b""
    sock.settimeout(3)
    try:
        while True:
            d = sock.recv(4096)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    return out


def _recv_headers(sock) -> bytes:
    out = b""
    sock.settimeout(3)
    while b"\r\n\r\n" not in out:
        d = sock.recv(1)
        if not d:
            break
        out += d
    return out


# =========================================================== A. pure helpers
check(ep.host_of("ex.com:443") == "ex.com", "host_of strips port")
check(ep.host_of("[::1]:8443") == "::1", "host_of strips v6 brackets+port")
check(ep.host_of("EX.COM.") == "ex.com", "host_of lowercases + trailing dot")
check(ep.host_of("") == "", "host_of empty")

allow_good = lambda h: (h == "good.test", "allowlisted" if h == "good.test" else "not allowed")
check(ep.decide("127.0.0.1", allow_good)[0] is True, "loopback always allowed")
check(ep.decide("anything.test", None)[0] is True, "no scope -> allow all")
check(ep.decide("good.test", allow_good)[0] is True, "in-scope allowed")
check(ep.decide("evil.test", allow_good)[0] is False, "out-of-scope blocked")


def _raises(_h):
    raise RuntimeError("scope exploded")


check(ep.decide("x.test", _raises)[0] is False, "scope error fails closed")


# =================================================== B/C. live HTTP forward
origin_port, origin_stop = _serve(_http_origin)
# Scope allows only good.test; loopback is auto-allowed so the origin is reachable.
proxy = ep.ScopeEgressProxy(scope_check=allow_good, bind_host="127.0.0.1").start()
try:
    # B: in-scope (loopback origin) is forwarded and the body comes back.
    s = socket.create_connection(("127.0.0.1", proxy.port))
    s.sendall(("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
               "Connection: close\r\n\r\n" % (origin_port, origin_port)).encode())
    resp = _recv_until_eof(s); s.close()
    check(b"200 OK" in resp and b"OK-ORIGIN" in resp, "in-scope HTTP reaches origin")
    check(proxy.allowed >= 1, "allowed decision recorded")

    # C: a host built 'at runtime' and NOT in scope is refused at the proxy.
    s = socket.create_connection(("127.0.0.1", proxy.port))
    s.sendall(b"GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n"
              b"Connection: close\r\n\r\n")
    resp = _recv_until_eof(s); s.close()
    check(b"403" in resp.split(b"\r\n", 1)[0], "out-of-scope HTTP -> 403")
    check(b"egress blocked" in resp, "403 body explains the block")
    blocked = [d for d in proxy.decisions if d["host"] == "evil.test"]
    check(blocked and blocked[-1]["allowed"] is False, "evil.test recorded as blocked")
    before = proxy.blocked
    check(before >= 1, "blocked counter incremented")
finally:
    proxy.stop()
    origin_stop.set()


# =================================================== D/E. live HTTPS CONNECT
echo_port, echo_stop = _serve(_echo)
proxy = ep.ScopeEgressProxy(scope_check=allow_good, bind_host="127.0.0.1").start()
try:
    # D: CONNECT to loopback (auto-allowed) opens a raw tunnel that relays bytes.
    s = socket.create_connection(("127.0.0.1", proxy.port))
    s.sendall(("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
               % (echo_port, echo_port)).encode())
    hdr = _recv_headers(s)
    check(b"200" in hdr.split(b"\r\n", 1)[0], "CONNECT in-scope -> 200 established")
    s.sendall(b"ping-through-tunnel")
    s.settimeout(3)
    echoed = s.recv(4096)
    check(echoed == b"ping-through-tunnel", "tunnel relays raw bytes both ways")
    s.close()

    # E: CONNECT to an out-of-scope host is refused before any tunnel opens.
    s = socket.create_connection(("127.0.0.1", proxy.port))
    s.sendall(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n")
    hdr = _recv_headers(s)
    check(b"403" in hdr.split(b"\r\n", 1)[0], "CONNECT out-of-scope -> 403")
    s.close()
    bad = [d for d in proxy.decisions if d["host"] == "evil.test"]
    check(bad and bad[-1]["allowed"] is False, "CONNECT block recorded")
finally:
    proxy.stop()
    echo_stop.set()


# =================================================== F. sandbox wiring
# build_run_argv injects the proxy env and keeps the image last; no proxy = unchanged.
argv = sandbox.build_run_argv("n", "img", ["sh", "-s"], "bridge",
                              proxy_env={"HTTP_PROXY": "http://host.docker.internal:9"})
check("-e" in argv and "HTTP_PROXY=http://host.docker.internal:9" in argv, "proxy env injected")
check(argv[-3:] == ["--workdir", "/tmp", "img"] or argv[argv.index("img") - 1] == "/tmp",
      "image stays after env/workdir")
plain = sandbox.build_run_argv("n", "img", ["sh", "-s"], "bridge")
check(not any(str(x).startswith("HTTP_PROXY=") for x in plain), "no proxy env when none given")


class _FakeProxy:
    def container_env(self):
        return {"HTTP_PROXY": "http://host.docker.internal:7777",
                "HTTPS_PROXY": "http://host.docker.internal:7777"}

    def proxy_url(self, *, for_container=True):
        return "http://host.docker.internal:7777"


captured = {}


def _fake_runner(argv, stdin, timeout):
    captured["argv"] = argv
    return {"returncode": 0, "stdout": "done", "stderr": ""}


res = sandbox.run("echo hi", scope=None, interpreter="sh", egress_proxy=_FakeProxy(),
                  _runner=_fake_runner, _docker_check=lambda: True)
check(res["ran"] is True, "sandbox ran with proxy wired")
check("HTTP_PROXY=http://host.docker.internal:7777" in captured["argv"], "run passes proxy env to docker")
check(res.get("egress", {}).get("scoped_proxy") == "http://host.docker.internal:7777", "egress recorded on result")
check("egress via scope-enforcing proxy" in res["isolation"], "isolation note added")

# Backward-compatible: no egress_proxy -> no proxy env, still runs.
captured.clear()
res2 = sandbox.run("echo hi", scope=None, interpreter="sh",
                   _runner=_fake_runner, _docker_check=lambda: True)
check(res2["ran"] is True and not any(str(x).startswith("HTTP_PROXY=") for x in captured["argv"]),
      "no proxy wired when none passed")
check("egress" not in res2, "no egress key without a proxy")


print(f"egress self-test PASS ({CHECKS} asserts)")
