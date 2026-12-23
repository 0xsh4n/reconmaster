"""Offline-but-real-HTTP offense demo: disposable inbox signup + OTP findings.

    python -m eval._offense_demo

Spins up two throwaway servers on 127.0.0.1 (stdlib http.server, no Docker, no
external network):

  * a deliberately vulnerable mock application (signup, verify, per-flaw
    verification endpoints, an unguarded dashboard), and
  * a mock mail.tm HTTP API that receives the signup verification email.

The product's real code (`offense.provision_inbox`/`wait_for_verification`,
`otp_bypass.test_verification`/`brute_force_otp`) then talks to them over real
HTTP. Every finding in the output comes from an actual request/response pair.
Writes `docs/offense-demo-results.json`.
"""

from __future__ import annotations

import json
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from recon import offense as off  # noqa: E402
from recon import otp_bypass as otp  # noqa: E402
from recon.autonomous_engine import (AutonomousEngine, AutonomousExecutor)  # noqa: E402


# --------------------------------------------------------------------------- #
# Mock application state
# --------------------------------------------------------------------------- #
class AppState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.otps: dict[str, str] = {}
        self.failures: dict[str, int] = {}
        self.signups: list[dict] = []
        self.requests: list[dict] = []   # request log for evidence


class _QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def _serve(handler_cls):
    srv = _QuietServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


INBOX_STATE = {
    "messages": {},   # address -> [message dicts]
    "tokens": {},     # bearer token -> address
    "deleted": [],
}


def make_inbox_handler():
    class InboxHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_a):  # noqa: D401 - quiet test server
            return

        def _json(self, code: int, payload) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                return json.loads(raw or b"{}")
            except Exception:
                return {}

        def _auth_address(self) -> str:
            auth = self.headers.get("Authorization") or ""
            tok = auth.replace("Bearer ", "").strip()
            return INBOX_STATE["tokens"].get(tok, "")

        def do_GET(self):  # noqa: N802
            parts = urlsplit(self.path)
            path = parts.path
            if path == "/domains":
                self._json(200, {"hydra:member": [
                    {"domain": "mock.test", "isActive": True, "isPrivate": False}]})
                return
            if path == "/messages":
                addr = self._auth_address()
                rows = INBOX_STATE["messages"].get(addr, [])
                self._json(200, {"hydra:member": [
                    {"id": m["id"], "subject": m["subject"],
                     "from": {"address": m["from"]},
                     "createdAt": m["createdAt"], "intro": m["intro"]}
                    for m in rows]})
                return
            m = re.match(r"^/messages/([^/]+)$", path)
            if m:
                addr = self._auth_address()
                for msg in INBOX_STATE["messages"].get(addr, []):
                    if msg["id"] == m.group(1):
                        self._json(200, msg)
                        return
                self._json(404, {"error": "not found"})
                return
            self._json(404, {"error": "unhandled"})

        def do_POST(self):  # noqa: N802
            body = self._body()
            if urlsplit(self.path).path == "/accounts":
                idx = len(INBOX_STATE["tokens"]) + 1
                INBOX_STATE["messages"].setdefault(body.get("address", ""), [])
                self._json(201, {"id": f"acc-{idx}", "address": body.get("address")})
                return
            if urlsplit(self.path).path == "/token":
                tok = "tok-" + secrets.token_hex(6)
                INBOX_STATE["tokens"][tok] = body.get("address", "")
                self._json(200, {"token": tok})
                return
            self._json(404, {"error": "unhandled"})

        def do_DELETE(self):  # noqa: N802
            if self.path.startswith("/accounts/"):
                INBOX_STATE["deleted"].append(self.path.rsplit("/", 1)[-1])
                self._json(204, {})
                return
            self._json(404, {"error": "unhandled"})

    return InboxHandler


def make_app_handler(inbox_base: str, app_state: AppState, app_holder: dict):
    class AppHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_a):
            return

        def _json(self, code: int, payload, headers=None) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            text = raw.decode("utf-8", "replace")
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/x-www-form-urlencoded" in ctype or (
                    text and not text.lstrip().startswith(("{", "["))):
                parsed = parse_qs(text, keep_blank_values=True)
                return {k: (v[0] if len(v) == 1 else v) for k, v in parsed.items()}
            try:
                return json.loads(raw or b"{}")
            except Exception:
                return {}

        def _log(self, method: str, path: str, body):
            if isinstance(body, dict):
                body = {k: ("***" if "pass" in str(k).lower() or "pwd" in str(k).lower()
                            else v) for k, v in body.items()}
            with app_state.lock:
                app_state.requests.append({
                    "method": method, "path": path,
                    "body": body if isinstance(body, (dict, list)) else str(body)[:200],
                })

        def do_GET(self):  # noqa: N802
            parts = urlsplit(self.path)
            path = parts.path
            self._log("GET", path, None)
            if path == "/api/config":
                self._json(200, {"app": "MockApp", "version": "1.0", "otp_length": 6})
                return
            if path == "/api/v1/dashboard":
                raw = b"<html><body><h1>Dashboard</h1><p>Welcome, operator.</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/verify":
                raw = b"<html><body>Email verified. You may continue.</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/signup":
                raw = (
                    b"<html><body><h1>Create your account</h1>"
                    b"<form method='post' action='/signup'>"
                    b"<input type='hidden' name='csrf' value='demo-csrf-token'>"
                    b"<input name='name' placeholder='Full name'>"
                    b"<input type='email' name='email' placeholder='Email'>"
                    b"<input type='password' name='password' placeholder='Password'>"
                    b"<button type='submit'>Sign up</button></form></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self._json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            path = urlsplit(self.path).path
            body = self._body()
            self._log("POST", path, body)
            if not isinstance(body, dict):
                body = {}
            code = body.get("code", "__MISSING__")
            email = str(body.get("email") or "")

            if path in ("/api/signup", "/signup"):
                if path == "/signup" and (
                        body.get("csrf") != "demo-csrf-token"
                        or not body.get("email") or not body.get("password")):
                    self._json(400, {"error": "missing required signup field"})
                    return
                otp_code = f"{secrets.randbelow(1_000_000):06d}"
                token = secrets.token_urlsafe(12)
                with app_state.lock:
                    app_state.otps[email] = otp_code
                    app_state.signups.append({"email": email, "name": body.get("name")})
                html = (f"<p>Welcome {body.get('name', '')},</p>"
                        f"<p>Your verification code is <b>{otp_code}</b>.</p>"
                        f"<p><a href='{app_holder['url']}/verify?token={token}'>"
                        f"Verify your email</a></p>")
                msg = {
                    "id": "m1", "subject": "Verify your email",
                    "from": "no-reply@mock.app", "createdAt": "2026-12-23T00:00:00Z",
                    "intro": f"Your verification code is {otp_code}",
                    "text": f"Your verification code is {otp_code}",
                    "html": [html],
                }
                INBOX_STATE["messages"].setdefault(email, []).insert(0, msg)
                self._json(201, {"ok": True, "message": "verification code sent"})
                return

            if path == "/api/verify":   # hardened reference endpoint
                with app_state.lock:
                    fails = app_state.failures.get(email, 0)
                    if fails >= 6:
                        self._json(429, {"error": "Too many attempts"},
                                   {"Retry-After": "60"})
                        return
                    expected = app_state.otps.get(email, "")
                    if expected and isinstance(code, str) and code == expected:
                        self._json(200, {"verified": True, "message": "Account verified"})
                    else:
                        app_state.failures[email] = fails + 1
                        self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/secure":   # control: strong verifier
                with app_state.lock:
                    k = f"secure:{email}"
                    fails = app_state.failures.get(k, 0)
                    if fails >= 12:
                        self._json(429, {"error": "Too many attempts"},
                                   {"Retry-After": "60"})
                        return
                    if code == "739104":
                        self._json(200, {"verified": True})
                    else:
                        app_state.failures[k] = fails + 1
                        self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/empty":
                if ("code" not in body or code is None
                        or (isinstance(code, str) and code.strip().lower()
                            in ("", "null", "undefined"))):
                    self._json(200, {"verified": True})
                else:
                    self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/nosql":
                if isinstance(code, (bool, list, dict)) or code in (0, "0"):
                    self._json(200, {"verified": True})
                else:
                    self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/default":
                if str(code) in ("000000", "111111", "222222", "123456"):
                    self._json(200, {"verified": True})
                else:
                    self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/leak":
                if str(code) == "918273":
                    self._json(200, {"verified": True})
                else:
                    self._json(400, {
                        "error": "Invalid code. Your verification code is 918273"})
                return

            if path == "/api/v1/verify/any":
                self._json(200, {"verified": True})
                return

            if path == "/api/v1/verify/unthrottled":
                if str(code) == "0042":
                    self._json(200, {"verified": True})
                else:
                    self._json(400, {"error": "Invalid verification code"})
                return

            if path == "/api/v1/verify/replay":
                if str(code) == "482913":
                    self._json(200, {"verified": True, "message": "Account verified"})
                else:
                    self._json(400, {"error": "Invalid verification code"})
                return

            self._json(404, {"error": "not found"})

    return AppHandler


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #
def post_json(url: str, body: dict) -> dict:
    r = requests.post(url, json=body, timeout=5)
    return {"status": r.status_code, "body": r.text, "headers": dict(r.headers)}


def run() -> dict:
    inbox_srv, inbox_base = _serve(make_inbox_handler())
    app_holder: dict = {"url": ""}
    app_state = AppState()
    app_srv, app_base = _serve(make_app_handler(inbox_base, app_state, app_holder))
    app_holder["url"] = app_base
    out: dict = {"demo_target": app_base, "mock_inbox": inbox_base, "flows": {}}
    try:
        # ---- A. autonomous signup + disposable inbox + OTP verification ----
        ident = off.generate_identity()
        inbox = off.provision_inbox("mail.tm", base_url=inbox_base)
        ident["email"] = inbox.address
        signup = post_json(app_base + "/api/signup", {
            "name": ident["name"], "username": ident["username"],
            "email": ident["email"], "password": ident["password"],
        })
        t0 = time.time()
        ver = inbox.wait_for_verification(timeout=5.0, poll=0.2,
                                          host_hint=app_base)
        elapsed = round(time.time() - t0, 3)
        assert ver is not None, "verification email not received from mock inbox"
        verify = post_json(app_base + "/api/verify", {
            "email": ident["email"], "code": ver["code"]})
        link_resp = requests.get(ver["link"], timeout=5)
        inbox.close()
        out["flows"]["autonomous_signup"] = {
            "identity": {"name": ident["name"], "username": ident["username"],
                         "email": ident["email"],
                         "password_length": len(ident["password"])},
            "inbox_provider": inbox.provider,
            "signup_http": signup["status"],
            "email_wait_seconds": elapsed,
            "extracted_otp": ver["code"],
            "extracted_link": ver["link"],
            "verify_http": verify["status"],
            "verify_body": verify["body"],
            "link_http": link_resp.status_code,
            "inbox_cleanup_called": bool(INBOX_STATE["deleted"]),
            "ok": (signup["status"] == 201 and verify["status"] == 200
                   and link_resp.status_code == 200),
        }

        # ---- A2. main engine live harness (probe /signup -> form -> inbox) ----
        class _DemoScope:
            test_identities: list = []

            def is_host_in_scope(self, _url):
                return True, "unrestricted demo"

        class _DemoRecorder:
            entries: list = []

        def _inbox_factory(provider="auto", timeout=15.0, base_url=""):
            return off.provision_inbox(provider or "mail.tm", timeout=timeout,
                                       base_url=base_url)

        ex = AutonomousExecutor.__new__(AutonomousExecutor)
        ex.session = requests.Session()
        ex.timeout = 5.0
        ex.verify_ssl = False
        ex.cancel_fn = lambda: False
        ex.scope = _DemoScope()
        ex.recorder = _DemoRecorder()
        ex.harvested_otp = {}
        ex.harvested_account = {}
        ex.inbox_factory = _inbox_factory

        eng = AutonomousEngine.__new__(AutonomousEngine)
        verify_url = app_base + "/api/verify"
        eng._account_harness_ran = False
        eng.profile = "active_controlled"
        eng.signup_config = {
            "enabled": True, "auto_inbox": True, "inbox_provider": "mail.tm",
            "inbox_base_url": inbox_base, "verify_url": verify_url,
            "verify_field": "code", "verify_timeout": 5.0,
        }
        eng.results = {}   # force live path discovery (no pre-seeded spider form)
        eng.scope = ex.scope
        eng.imported_endpoints = []
        eng.recorder = ex.recorder
        eng.offense_email = off.DEFAULT_EMAIL
        eng.inbox_provider = "mail.tm"
        eng.inbox_base_url = inbox_base
        eng.targets = [SimpleNamespace(url=app_base, value=app_base, kind="url")]
        eng._harvested_otp = {}
        eng._harvested_account = {}
        eng.executor = ex
        eng.timeout = 5.0
        eng.verify_ssl = False
        eng._log = lambda *_a, **_k: None
        eng._is_cancelled = lambda: False
        eng._emit = lambda *_a, **_k: None
        eng._run_once = lambda _key, action: {
            "ok": True, "data": ex._cap_account_signup(action.args)}
        eng._run_account_harness("targeted_vuln_testing")
        hdata = eng.results.get("account_harness") or {}
        hver = hdata.get("verification") or {}
        out["flows"]["engine_live_harness"] = {
            "ok": bool(hdata.get("accepted") and hdata.get("verified")
                       and eng._harvested_otp.get(verify_url) == hdata.get("valid_code")
                       and ex.harvested_otp == eng._harvested_otp
                       and bool(ex.harvested_account)),
            "discovery": "live GET probe of /signup (no pre-seeded form)",
            "target": app_base,
            "default_email": off.DEFAULT_EMAIL,
            "email_used": hdata.get("email"),
            "inbox_address": (hdata.get("inbox") or {}).get("address"),
            "signup_http": (hdata.get("signup") or {}).get("status"),
            "signup_encoding": (hdata.get("signup") or {}).get("encoding"),
            "signup_fields": (hdata.get("signup") or {}).get("fields_sent"),
            "verification_required": hdata.get("verification_required"),
            "verified": hdata.get("verified"),
            "verification_method": hver.get("method"),
            "verification_http": hver.get("status"),
            "valid_code_extracted": hdata.get("valid_code"),
            "verify_url": verify_url,
            "harvested_otp_keys": sorted(eng._harvested_otp.keys()),
            "harvested_account": eng._harvested_account,
            "executor_synced": (ex.harvested_otp == eng._harvested_otp
                                and bool(ex.harvested_account)),
            "evidence": hdata.get("evidence"),
        }

        # ---- B. hardening control: strong verifier should yield no findings --
        def run_endpoint(path: str, *, label: str, **kw) -> dict:
            url = app_base + path
            res = otp.test_verification(
                url, send=lambda b: post_json(url, b),
                base_body=kw.pop("base_body", {"email": "probe@app.mock",
                                               "code": "000000"}),
                **kw)
            return {
                "label": label, "url": path,
                "tested": res["tested"],
                "control": {k: res["control"][k] for k in ("status", "rejected")},
                "rate_limited": res["rate_limited"],
                "findings": res["findings"],
                "notes": res["notes"],
            }

        out["flows"]["strong_control"] = run_endpoint(
            "/api/v1/verify/secure", label="hardened reference verifier",
            base_body={"email": "control@app.mock", "code": "000000"},
            max_bad_attempts=20, bypasses=True, check_rate_limit=True)

        results = []
        results.append(run_endpoint(
            "/api/v1/verify/empty", label="missing/empty/null accepted",
            base_body={"email": "p1@app.mock", "code": "000000"},
            max_bad_attempts=4, bypasses=True, check_rate_limit=False))
        results.append(run_endpoint(
            "/api/v1/verify/nosql", label="type confusion / NoSQL operator",
            base_body={"email": "p2@app.mock", "code": "000000"},
            max_bad_attempts=4, bypasses=True, check_rate_limit=False))
        results.append(run_endpoint(
            "/api/v1/verify/default", label="static default code",
            base_body={"email": "p3@app.mock", "code": "999999"},
            max_bad_attempts=4, bypasses=True, check_rate_limit=False))
        results.append(run_endpoint(
            "/api/v1/verify/leak", label="OTP disclosed in error response",
            base_body={"email": "p4@app.mock", "code": "000000"},
            max_bad_attempts=2, bypasses=False, check_rate_limit=False))
        results.append(run_endpoint(
            "/api/v1/verify/any", label="endpoint accepts any code",
            base_body={"email": "p5@app.mock", "code": "000000"},
            max_bad_attempts=2, bypasses=False, check_rate_limit=False))
        results.append(run_endpoint(
            "/api/v1/verify/unthrottled", label="no throttling + 4-digit OTP",
            base_body={"email": "p6@app.mock", "code": "0000"},
            code_length=4, bypasses=False, check_rate_limit=False,
            brute_force=True, max_bruteforce=200))

        replay_url = app_base + "/api/v1/verify/replay"
        res = otp.test_verification(
            replay_url, send=lambda b: post_json(replay_url, b),
            base_body={"email": "owner@app.mock", "code": "000000"},
            valid_code="482913", max_bad_attempts=2, bypasses=False,
            check_rate_limit=False,
            other_send=lambda b: post_json(replay_url, {**b, "email": "victim2@app.mock"}),
            replay_send=lambda b: post_json(replay_url, b))
        results.append({
            "label": "valid OTP replay + cross-account reuse", "url": "/api/v1/verify/replay",
            "tested": res["tested"],
            "control": {k: res["control"][k] for k in ("status", "rejected")},
            "rate_limited": res["rate_limited"], "findings": res["findings"],
            "notes": res["notes"],
        })

        # Skip-verification: a fresh unverified session reaches the dashboard.
        verify_url = app_base + "/api/v1/verify/empty"
        res = otp.test_verification(
            verify_url, send=lambda b: post_json(verify_url, b),
            base_body={"email": "fresh@app.mock", "code": "000000"},
            max_bad_attempts=2, bypasses=False, check_rate_limit=False,
            post_url=app_base + "/api/v1/dashboard",
            get_url=lambda u: {"status": requests.get(u, timeout=5).status_code,
                               "body": requests.get(u, timeout=5).text,
                               "headers": {}})
        results.append({
            "label": "unverified session reaches protected dashboard",
            "url": "/api/v1/dashboard",
            "tested": res["tested"],
            "control": {k: res["control"][k] for k in ("status", "rejected")},
            "rate_limited": res["rate_limited"], "findings": res["findings"],
            "notes": res["notes"],
        })
        out["flows"]["findings"] = results

        # ---- C. consolidated evidence table --------------------------------
        flat = []
        for block in results:
            for f in block["findings"]:
                flat.append({
                    "endpoint": block["url"], "subtype": f.get("subtype"),
                    "severity": f.get("severity"), "cwe": f.get("cwe"),
                    "title": f.get("title"), "evidence": f.get("evidence"),
                    "request": f.get("request_evidence")
                    or f.get("request"),
                    "response": f.get("response_evidence") or f.get("response"),
                    "value": None if f.get("parameter_value") is None
                    else str(f.get("parameter_value"))[:80],
                    "accepted_values": f.get("accepted_values") or [],
                })
        out["evidence_table"] = flat
        out["totals"] = {
            "endpoints_tested": len(results) + 1,
            "findings": len(flat),
            "by_subtype": {s: sum(1 for f in flat if f["subtype"] == s)
                           for s in sorted({f["subtype"] for f in flat})},
            "app_requests_logged": len(app_state.requests),
        }
    finally:
        inbox_srv.shutdown()
        app_srv.shutdown()
        inbox_srv.server_close()
        app_srv.server_close()
    return out


def main() -> None:
    out = run()
    dest = ROOT / "docs" / "offense-demo-results.json"
    dest.write_text(json.dumps(out, indent=2), encoding="utf-8")
    s = out["flows"]["autonomous_signup"]
    print("AUTONOMOUS SIGNUP:", "PASS" if s["ok"] else "FAIL",
          f"({s['inbox_provider']} -> {s['identity']['email']} signup HTTP {s['signup_http']}, "
          f"otp={s['extracted_otp']}, verify HTTP {s['verify_http']}, "
          f"link HTTP {s['link_http']}, {s['email_wait_seconds']}s)")
    h = out["flows"]["engine_live_harness"]
    print("ENGINE LIVE HARNESS:", "PASS" if h["ok"] else "FAIL",
          f"({h['discovery']} -> {h['email_used']} signup HTTP {h['signup_http']} "
          f"({h['signup_encoding']}), otp={h['valid_code_extracted']}, "
          f"verified={h['verified']} via {h['verification_method']}, "
          f"executor_synced={h['executor_synced']})")
    strong = out["flows"]["strong_control"]
    print(f"STRONG CONTROL: findings={len(strong['findings'])} "
          f"rate_limited={strong['rate_limited']} tested={strong['tested']}")
    print("FINDINGS:")
    for f in out["evidence_table"]:
        vals = ",".join(f.get("accepted_values") or [])
        print(f"  - [{f['severity']}/{f['subtype']}] {f['endpoint']} : {f['title']} [{vals}]")
    print("TOTALS:", json.dumps(out["totals"]))
    print("wrote", dest)


if __name__ == "__main__":
    main()
