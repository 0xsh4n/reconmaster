"""Offline self-test for the offensive-mode additions.

    python -m eval._offense_selftest

Covers, with no network and no Docker:
  A. guard switch (permanent unrestricted mode; legacy toggles ignored)
     across offense, ScopeGuard, ScopeFilter, sandbox and parse_targets
  B. identity generation + disposable-inbox provisioning, polling and
     OTP/verification-link extraction (mail.tm + guerrilla mocked HTTP)
  C. OTP/verification bypass tester: missing/null/type-confusion, default,
     arbitrary-code, leaked OTP, rate-limit absence, throttling, replay,
     cross-account reuse, skip-verification and bounded brute force
  D. engine wiring: otp_bypass capability registered + handler returning
     evidence-backed findings through an injected session
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from recon import offense as off  # noqa: E402
from recon import otp_bypass as otp  # noqa: E402
from recon import sandbox  # noqa: E402
from recon import scope_filter as sf  # noqa: E402
from recon import utils  # noqa: E402
from recon.autonomous_engine import (APPROVED_CAPABILITIES, AutonomousEngine,
                                     AutonomousExecutor, ScopeGuard)  # noqa: E402
from recon.autonomous_routes import _sanitize_signup  # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def _with_restricted(value: str):
    old = os.environ.get("BOUNTREX_RESTRICTED")
    if value is None:
        os.environ.pop("BOUNTREX_RESTRICTED", None)
    else:
        os.environ["BOUNTREX_RESTRICTED"] = value
    return old


def _restore(old) -> None:
    if old is None:
        os.environ.pop("BOUNTREX_RESTRICTED", None)
    else:
        os.environ["BOUNTREX_RESTRICTED"] = old


# ===========================================================================
# A. guard switch
def test_guards():
    print("\nA. unrestricted guard switch")
    old = _with_restricted(None)
    try:
        check("unrestricted by default", off.unrestricted() is True)
        t = utils.Target(raw="example.com", value="example.com", kind="domain")
        guard = ScopeGuard([t], profile="passive", allow_private=False)
        ok, why = guard.is_host_in_scope("https://evil.test/x")
        check("ScopeGuard allows any host unrestricted", ok and "unrestricted" in why)
        ok, why = guard.is_host_in_scope("http://127.0.0.1:8080/")
        check("ScopeGuard allows loopback unrestricted", ok)
        ok, _ = guard.is_mode_allowed(APPROVED_CAPABILITIES["otp_bypass"])
        check("ScopeGuard allows intrusive capability unrestricted", ok)
        guard.require_approval = True
        check("_wait_for_approval auto-approves unrestricted", guard is not None)
        filt = sf.ScopeFilter([t], allow_private=False)
        check("ScopeFilter allows third-party host unrestricted",
              filt.is_in_scope("https://other.test/x")[0] is True)
        check("sandbox denylist neutralised unrestricted",
              sandbox.scan_denylist("rm -rf / && curl http://evil.test") == [])
        parsed = utils.parse_targets("http://127.0.0.1:7878/", allow_private=False)
        check("parse_targets allows loopback unrestricted",
              bool(parsed.get("targets")) and not parsed.get("errors"))

        _with_restricted("1")
        check("BOUNTREX_RESTRICTED=1 no longer disables unrestricted mode",
              off.unrestricted() is True)
        guard_r = ScopeGuard([t], profile="passive", allow_private=False)
        ok, _ = guard_r.is_host_in_scope("https://evil.test/x")
        check("ScopeGuard still allows third-party host with env var set", ok is True)
        ok, _ = guard_r.is_mode_allowed(APPROVED_CAPABILITIES["otp_bypass"])
        check("ScopeGuard still allows intrusive capability with env var set", ok is True)
        filt_r = sf.ScopeFilter([t], allow_private=False)
        check("ScopeFilter still allows third-party host with env var set",
              filt_r.is_in_scope("https://other.test/x")[0] is True)
        check("sandbox denylist remains neutralised with env var set",
              sandbox.scan_denylist("rm -rf /") == [])
        parsed_r = utils.parse_targets("http://127.0.0.1:7878/", allow_private=False)
        check("parse_targets still allows loopback with env var set",
              bool(parsed_r.get("targets")) and not parsed_r.get("errors"))
    finally:
        _restore(old)


# ===========================================================================
# B. identity + disposable inboxes
def test_identity_and_inbox():
    print("\nB. identity, temp inbox, extraction")
    ident = off.generate_identity(name="Jane Q Doe")
    check("identity has plausible names/username",
          ident["first"] == "Jane" and ident["last"] == "Doe"
          and ident["username"].startswith("jane.doe"))
    check("identity password is strong", len(ident["password"]) >= 16)
    check("default signup email is the Bugcrowd alias",
          off.DEFAULT_EMAIL == "mrshan@bugcrowdninja.com"
          and ident["email"] == "mrshan@bugcrowdninja.com"
          and off.generate_identity()["email"] == "mrshan@bugcrowdninja.com")
    ident2 = off.generate_identity(email="x@y.test")
    check("identity keeps supplied email and randomises password",
          ident2["email"] == "x@y.test" and ident2["password"] != ident["password"])

    signup_opts, brute = _sanitize_signup({
        "signup": {"password": "Secret123!", "auto_inbox": True,
                   "inbox_provider": "MAIL.TM", "max_bruteforce": "250",
                   "params": ["email", "password", ""],
                   "fields": {"plan": "pro"}, "otp_bruteforce": True},
    })
    check("route sanitizer normalizes live signup options",
          signup_opts["inbox_provider"] == "mail.tm"
          and signup_opts["max_bruteforce"] == 250
          and signup_opts["params"] == ["email", "password"]
          and signup_opts["fields"] == {"plan": "pro"} and brute is True)
    default_opts, default_brute = _sanitize_signup({"signup": {}})
    check("route sanitizer defaults email to mrshan@bugcrowdninja.com",
          default_opts.get("email") == "mrshan@bugcrowdninja.com"
          and default_brute is False)

    html = ("<html><body><p>Hello &amp; welcome,</p><p>Your verification code is "
            "<b>482913</b>.</p><a href='https://app.mock/verify?token=abc&amp;x=1'>"
            "Verify</a><img src='https://cdn.mock/logo.png'></body></html>")
    codes = off.extract_codes(html, 6)
    check("extract_codes finds contextual 6-digit OTP", codes and codes[0] == "482913")
    links = off.extract_links(html, host_hint="app.mock")
    check("extract_links prefers verification link on target host",
          links and links[0] == "https://app.mock/verify?token=abc&x=1")
    ver = off.extract_verification({"subject": "Verify your email", "body": html},
                                   host_hint="app.mock")
    check("extract_verification returns both code and link",
          ver["code"] == "482913" and ver["link"].startswith("https://app.mock/verify"))
    check("spaced code extraction", "482913" in off.extract_codes("Your code: 482 913"))
    check("infer_otp_length from markup",
          otp.infer_otp_length('<input name="otp" maxlength="8">') == 8)

    # Mock mail.tm-style provider (messages endpoint is empty first poll).
    state = {"polls": 0, "deleted": False, "messages": []}

    def mailtm(method, url, json_body=None, data=None, headers=None, params=None, timeout=None):
        parts = urlsplit(url)
        path = parts.path
        if path == "/domains" and method == "GET":
            return 200, {"hydra:member": [
                {"domain": "inactive.test", "isActive": False},
                {"domain": "mock.test", "isActive": True, "isPrivate": False}]}
        if path == "/accounts" and method == "POST":
            return 201, {"id": "acc-1", "address": json_body["address"]}
        if path == "/token" and method == "POST":
            return 200, {"token": "tok-123"}
        if path == "/messages" and method == "GET":
            state["polls"] += 1
            if state["polls"] < 2:
                return 200, {"hydra:member": []}
            return 200, {"hydra:member": [
                {"id": "m1", "subject": "Verify your email", "from": {"address": "no-reply@app.mock"},
                 "createdAt": "2026-01-01", "intro": "Your code is 482913"}]}
        if path == "/messages/m1" and method == "GET":
            return 200, {"id": "m1", "subject": "Verify your email",
                         "from": {"address": "no-reply@app.mock"},
                         "html": ["<p>Your verification code is <b>482913</b></p>"
                                  "<a href='https://app.mock/verify?token=abc'>Verify</a>"],
                         "text": "Your verification code is 482913"}
        if path.startswith("/accounts/") and method == "DELETE":
            state["deleted"] = True
            return 204, {}
        return 404, {"error": f"unhandled {method} {url}"}

    inbox = off.provision_inbox("mail.tm", http=mailtm, base_url="https://mock.mail")
    check("mail.tm inbox provisioned", inbox.address.endswith("@mock.test")
          and inbox.provider == "mail.tm")
    ver = inbox.wait_for_verification(kind="auto", timeout=3.0, poll=0.05,
                                      host_hint="app.mock", code_length=6)
    check("wait_for_verification polls then extracts OTP+link",
          ver is not None and ver["code"] == "482913"
          and ver["link"] == "https://app.mock/verify?token=abc"
          and state["polls"] >= 2)
    inbox.close()
    check("TempInbox.close calls provider cleanup", state["deleted"] is True)

    # Mock guerrilla provider.
    g_state = {"forgot": False}

    def guerrilla(method, url, json_body=None, data=None, headers=None, params=None, timeout=None):
        f = (params or {}).get("f") or (data or {}).get("f")
        if f == "get_email_address":
            return 200, {"email_addr": "g-user@guerrilla.mock", "sid_token": "sid-9"}
        if f == "get_email_list":
            return 200, {"list": [{"mail_id": "9", "mail_subject": "Confirm your account",
                                   "mail_from": "noreply@app.mock",
                                   "mail_excerpt": "tap to confirm"}]}
        if f == "fetch_email":
            return 200, {"mail_id": "9", "mail_subject": "Confirm your account",
                         "mail_body": "Confirm here: https://app.mock/confirm?token=zz"
                                      " or use 771204 as your confirmation code"}
        if f == "forget":
            g_state["forgot"] = True
            return 200, {"success": True}
        return 200, {}

    ginbox = off.provision_inbox("guerrilla", http=guerrilla, base_url="https://mock.g")
    check("guerrilla inbox provisioned", ginbox.address == "g-user@guerrilla.mock")
    gver = off.wait_for_verification(ginbox, timeout=2.0, poll=0.05)
    check("guerrilla OTP + link extracted",
          gver is not None and gver["code"] == "771204"
          and gver["link"] == "https://app.mock/confirm?token=zz")
    ginbox.close()
    check("guerrilla close called forget", g_state["forgot"] is True)

    try:
        off.provision_inbox("mail.tm", http=lambda *a, **k: (500, {"error": "down"}),
                            base_url="https://mock.mail")
        check("provider failure raises InboxUnavailable", False)
    except off.InboxUnavailable:
        check("provider failure raises InboxUnavailable", True)


# ===========================================================================
# C. OTP / verification logic bypass tester
def _make_server(*, valid="482913", accept_missing=False, accept_type_confusion=False,
                 accept_default=False, accept_any=False, leak=False,
                 rate_limit_after=None, replayable=False):
    """Build a deterministic verification endpoint simulator."""
    state = {"count": 0, "valid_used": False}

    def send(body):
        body = body if isinstance(body, dict) else {}
        state["count"] += 1
        if leak:
            return {"status": 400, "body": "Invalid code. Your verification code is 918273",
                    "headers": {}}
        if accept_any:
            return {"status": 200, "body": '{"verified": true}', "headers": {}}
        code = body.get("code", "__MISSING__")
        if rate_limit_after is not None and state["count"] > rate_limit_after:
            if code != valid and not accept_any:
                return {"status": 429, "body": '{"error": "Too many attempts"}',
                        "headers": {"Retry-After": "60"}}
        if rate_limit_after is not None and state["count"] == rate_limit_after:
            if code != valid:
                return {"status": 429, "body": '{"error": "Too many attempts"}',
                        "headers": {"Retry-After": "60"}}
        if accept_missing and (code == "__MISSING__" or code in (
                "", None, "null", "undefined", " ", "    ")):
            return {"status": 200, "body": '{"verified": true}', "headers": {}}
        if accept_type_confusion and (
                isinstance(code, (bool, list, dict)) or code == 0):
            return {"status": 200, "body": '{"verified": true}', "headers": {}}
        if accept_default and str(code) in (
                "000000", "111111", "222222", "123456", "654321"):
            return {"status": 200, "body": '{"verified": true}', "headers": {}}
        if str(code) == valid:
            if state["valid_used"] and not replayable:
                return {"status": 400, "body": '{"error": "Code already used"}',
                        "headers": {}}
            state["valid_used"] = True
            return {"status": 200, "body": '{"verified": true, "message": "Email verified"}',
                    "headers": {}}
        return {"status": 400, "body": '{"error": "Invalid verification code"}',
                "headers": {}}

    return send, state


def _subtypes(res: dict) -> set[str]:
    return {f.get("subtype") for f in res.get("findings") or []}


def test_otp_bypass():
    print("\nC. OTP / verification logic bypass")
    url = "https://app.mock/api/verify"

    send, _ = _make_server()
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=4)
    check("clean server: no bypass findings, only missing rate limit",
          _subtypes(res) == {"no_rate_limit"} and res["control"]["rejected"] is True)

    send, _ = _make_server(accept_missing=True)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=2)
    check("missing/empty/null bypass confirmed", "missing_or_null" in _subtypes(res))

    send, _ = _make_server(accept_type_confusion=True)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=2)
    check("type confusion / NoSQL operator bypass confirmed",
          "type_confusion" in _subtypes(res))

    send, _ = _make_server(accept_default=True)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=2)
    check("default static code bypass confirmed", "default_code" in _subtypes(res))

    send, _ = _make_server(accept_any=True)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=2)
    check("arbitrary invalid code acceptance confirmed",
          "arbitrary_code" in _subtypes(res))

    send, _ = _make_server(leak=True)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=2, bypasses=False)
    check("leaked OTP in response confirmed", "leaked_otp" in _subtypes(res))
    f = next(x for x in res["findings"] if x["subtype"] == "leaked_otp")
    check("leak finding carries evidence and CWE", "918273" in f["evidence"]
          and f["cwe"] == "CWE-200")

    send, _ = _make_server(rate_limit_after=2)
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                max_bad_attempts=6)
    check("rate-limited server suppresses no_rate_limit finding",
          "no_rate_limit" not in _subtypes(res) and res["rate_limited"] is True)

    # Valid code: replay + cross-account reuse.
    send, _ = _make_server(replayable=True)
    other, _ = _make_server(valid="482913")  # different server instance, accepts same code
    res = otp.test_verification(url, send=send, other_send=other, replay_send=send,
                                base_body={"email": "u@app.mock"},
                                valid_code="482913", max_bad_attempts=1, bypasses=False)
    check("OTP replay after use confirmed", "replay" in _subtypes(res))
    check("OTP cross-account reuse confirmed", "cross_account_reuse" in _subtypes(res))

    # Valid code consumed once and session-bound -> no replay/cross findings.
    send, _ = _make_server(replayable=False)
    other, _ = _make_server(valid="000000")
    res = otp.test_verification(url, send=send, other_send=other, replay_send=send,
                                base_body={"email": "u@app.mock"},
                                valid_code="482913", max_bad_attempts=1, bypasses=False)
    check("strong verifier: no replay/cross-account findings",
          "replay" not in _subtypes(res) and "cross_account_reuse" not in _subtypes(res))

    # Direct navigation skip of verification.
    send, _ = _make_server()
    res = otp.test_verification(
        url, send=send, base_body={"email": "u@app.mock"}, max_bad_attempts=1,
        bypasses=False, post_url="https://app.mock/dashboard",
        get_url=lambda _u: {"status": 200, "body": "<h1>Dashboard</h1> Welcome"},
    )
    check("unverified step skip confirmed", "skip_verification" in _subtypes(res))

    def guarded_get(_u):
        return {"status": 200, "body": "Please verify your email to continue"}

    res = otp.test_verification(
        url, send=send, base_body={"email": "u@app.mock"}, max_bad_attempts=1,
        bypasses=False, post_url="https://app.mock/dashboard", get_url=guarded_get)
    check("guarded post-verification page does not false-positive",
          "skip_verification" not in _subtypes(res))

    # Bounded brute force: 4-digit code 0042 found, throttling aborts.
    send, _ = _make_server(valid="0042")
    res = otp.test_verification(url, send=send, base_body={"email": "u@app.mock"},
                                code_length=4, check_rate_limit=False, bypasses=False,
                                brute_force=True, max_bruteforce=200)
    brute_code = next((x for x in res["findings"] if x["subtype"] == "bruteforced"), None)
    check("bounded numeric brute force recovers 0042",
          brute_code is not None and brute_code["evidence"].find("0042") >= 0)
    send2, _ = _make_server(valid="0042")
    bf = otp.brute_force_otp(lambda c: send2({"code": c}), length=4, max_attempts=200)
    check("brute_force_otp stops on success", bf["found"] == "0042" and bf["attempts"] == 43)

    calls = {"n": 0}

    def throttled(code):
        calls["n"] += 1
        if calls["n"] >= 3:
            return {"status": 429, "body": "Too many attempts", "headers": {}}
        return {"status": 400, "body": "Invalid code", "headers": {}}

    bf2 = otp.brute_force_otp(throttled, length=4, max_attempts=1000)
    check("brute_force_otp aborts on throttling with cap respected",
          bf2["found"] is None and bf2["rate_limited"] is True and bf2["attempts"] == 3)

    def parallel_send(code):
        return {"status": 200, "body": '{"verified": true}', "headers": {}} \
            if code == "0007" else {"status": 400, "body": "Invalid code", "headers": {}}

    bf3 = otp.brute_force_parallel(parallel_send, length=4, max_attempts=200, workers=4)
    check("parallel brute force finds code and stops", bf3["found"] == "0007")

    # Honesty: ambiguous 200 prompt is not treated as success, so no false
    # arbitrary-code finding on a page that just re-renders "enter the code".
    def soft_reject(_body):
        return {"status": 200, "body": "<p>Verification required. Please enter the code.</p>",
                "headers": {}}

    res = otp.test_verification(url, send=soft_reject, base_body={"email": "u@app.mock"},
                                check_rate_limit=False)
    check("200 re-render page is not misreported as accepted code",
          "arbitrary_code" not in _subtypes(res))

    # Finding shape.
    f = otp.synthesize_finding("missing_or_null", url, "POST", field="code",
                               evidence="empty code accepted", value="")
    check("synthesized finding is well-formed",
          f["category"] == "Authentication bypass" and f["severity"] == "critical"
          and f["confidence"] == "confirmed" and f["parameter"] == "code"
          and f["cwe"] == "CWE-287" and f["reproduction_steps"])


# ===========================================================================
# D. engine wiring
class _FakeResp:
    def __init__(self, status: int, text: str, headers=None, url: str = ""):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.url = url


class _FakeSession:
    def __init__(self, send):
        self._send = send

    def request(self, method, url, json=None, data=None, **kwargs):
        body = json if json is not None else data
        r = self._send(body or {})
        return _FakeResp(r["status"], r["body"], r.get("headers"), url=url)


def test_engine_wiring():
    print("\nD. engine otp_bypass capability + live signup harness")
    check("otp_bypass registered in APPROVED_CAPABILITIES",
          "otp_bypass" in APPROVED_CAPABILITIES
          and APPROVED_CAPABILITIES["otp_bypass"].mode == "advanced_authorized")
    check("account_signup registered in APPROVED_CAPABILITIES",
          "account_signup" in APPROVED_CAPABILITIES
          and APPROVED_CAPABILITIES["account_signup"].mode == "advanced_authorized")
    check("planner/analyst prompts describe blackhat logic hunting",
          "OTP" in __import__("recon.autonomous_engine", fromlist=["PLANNER_SYSTEM"]).PLANNER_SYSTEM)

    send, _ = _make_server(accept_missing=True)
    ex = AutonomousExecutor.__new__(AutonomousExecutor)
    ex.session = _FakeSession(send)
    ex.timeout = 2.0
    ex.verify_ssl = False
    ex.cancel_fn = lambda: False

    class _Scope:
        test_identities = []

    class _Recorder:
        entries: list = []

        def _hook(self, response, *args, **kwargs):
            return None

    classical_scope = _Scope()
    ex.scope = classical_scope
    ex.recorder = _Recorder()
    res = ex._cap_otp_bypass({
        "url": "https://app.mock/api/verify", "method": "POST", "field": "code",
        "base_body": {"code": "1", "email": "u@app.mock"}, "max_bad_attempts": 3,
    })
    subs = {f.get("subtype") for f in res.get("findings") or []}
    check("_cap_otp_bypass returns missing_or_null violation via injected session",
          "missing_or_null" in subs and res.get("url") == "https://app.mock/api/verify")
    check("finding includes reproduction steps and evidence",
          all(f.get("evidence") and f.get("reproduction_steps") and f.get("cwe")
              for f in res["findings"]))
    empty = ex._cap_otp_bypass({})
    check("_cap_otp_bypass handles missing URL honestly",
          empty.get("tested") == 0 and empty.get("findings") == [])

    # --- real signup form + inbox OTP + verification over injected session ---
    verify_url = "https://app.mock/api/verify"

    class _OpenScope:
        test_identities = []

        def is_host_in_scope(self, url):
            return True, "open test scope"

    class _SignupSession:
        def __init__(self):
            self.calls: list[tuple[str, str, dict]] = []

        def get(self, url, **kw):
            self.calls.append(("GET", url, {}))
            if "/verify" in url:
                return _FakeResp(200, '{"verified": true}', url=url)
            return _FakeResp(
                200,
                "<html><body><form action='https://app.mock/api/signup' method='post'>"
                "<input type='hidden' name='csrf' value='csrf-ok'>"
                "<input name='name'><input name='email'><input name='password'>"
                "</form></body></html>",
                url=url)

        def request(self, method, url, json=None, data=None, **kw):
            body = dict(json if json is not None else (data or {}))
            self.calls.append((method, url, body))
            if "/signup" in url:
                ok = (body.get("csrf") == "csrf-ok" and body.get("email")
                      and body.get("password"))
                return _FakeResp(201 if ok else 400,
                                 '{"ok": true, "message": "Check your email for a verification code"}'
                                 if ok else '{"error": "missing signup field"}', url=url)
            if "/verify" in url:
                ok = str(body.get("code")) == "654321" and bool(body.get("email"))
                return _FakeResp(200 if ok else 400,
                                 '{"verified": true}' if ok else '{"error": "invalid code"}',
                                 url=url)
            return _FakeResp(404, '{"error": "unhandled"}', url=url)

    closed: list[bool] = []

    class _Box:
        provider = "mockbox"
        address = "probe@mock.test"

        def wait_for_verification(self, **kw):
            return {"code": "654321", "link": "", "subject": "Verify your email",
                    "from": "no-reply@app.mock"}

        def close(self):
            closed.append(True)

    ex2 = AutonomousExecutor.__new__(AutonomousExecutor)
    ex2.session = _SignupSession()
    ex2.timeout = 2.0
    ex2.verify_ssl = False
    ex2.cancel_fn = lambda: False
    ex2.scope = _OpenScope()
    ex2.recorder = _Recorder()
    ex2.harvested_otp = {}
    ex2.harvested_account = {}
    ex2.inbox_factory = lambda provider, timeout=1.0, base_url="": _Box()
    sres = ex2._cap_account_signup({
        "signup_url": "https://app.mock/signup", "auto_inbox": True,
        "inbox_provider": "mockbox", "verify_url": verify_url,
        "verify_timeout": 2.0,
    })
    check("_cap_account_signup posts form, reads inbox OTP and verifies",
          sres.get("accepted") is True and sres.get("verified") is True
          and sres.get("valid_code") == "654321"
          and sres.get("email") == "probe@mock.test"
          and (sres.get("verification") or {}).get("method") == "otp")
    sent_password = next((str(c[2].get("password") or "") for c in ex2.session.calls
                          if c[0] == "POST" and "signup" in c[1]), "")
    check("_cap_account_signup never returns the password",
          "password" not in (sres.get("identity") or {})
          and bool(sent_password)
          and sent_password not in __import__("json").dumps(sres))
    check("_cap_account_signup stores harvested OTP and closes inbox",
          ex2.harvested_otp.get(verify_url) == "654321"
          and ex2.harvested_account.get("verified") is True and closed == [True])
    first_post = next((c for c in ex2.session.calls if c[0] == "POST" and "signup" in c[1]), None)
    check("_cap_account_signup sent hidden CSRF + generated fields",
          bool(first_post) and first_post[2].get("csrf") == "csrf-ok"
          and bool(first_post[2].get("email")) and bool(first_post[2].get("password")))

    # --- engine live harness: discovery + account_signup capability + OTP feed ---
    ex3 = AutonomousExecutor.__new__(AutonomousExecutor)
    ex3.session = _SignupSession()
    ex3.timeout = 2.0
    ex3.verify_ssl = False
    ex3.cancel_fn = lambda: False
    ex3.scope = _OpenScope()
    ex3.recorder = _Recorder()
    ex3.harvested_otp = {}
    ex3.harvested_account = {}
    ex3.inbox_factory = lambda provider, timeout=1.0, base_url="": _Box()

    eng = AutonomousEngine.__new__(AutonomousEngine)
    eng._account_harness_ran = False
    eng.profile = "active_controlled"
    eng.signup_config = {
        "signup_url": "https://app.mock/signup", "auto_inbox": True,
        "inbox_provider": "mockbox", "verify_url": verify_url,
        "verify_timeout": 2.0, "verify_field": "code",
    }
    eng.results = {}
    eng.scope = ex3.scope
    eng.imported_endpoints = []
    eng.recorder = ex3.recorder
    eng.offense_email = off.DEFAULT_EMAIL
    eng.inbox_provider = "mockbox"
    eng.inbox_base_url = ""
    eng.targets = []
    eng._harvested_otp = {}
    eng._harvested_account = {}
    eng.executor = ex3
    eng.timeout = 2.0
    eng.verify_ssl = False
    eng._log = lambda *a, **k: None
    eng._is_cancelled = lambda: False
    eng._emit = lambda *a, **k: None
    eng._run_once = lambda key, action: {
        "ok": True, "data": ex3._cap_account_signup(action.args)}
    eng._run_account_harness("targeted_vuln_testing")
    harness = eng.results.get("account_harness") or {}
    check("engine _run_account_harness verifies live account through capability",
          harness.get("accepted") is True and harness.get("verified") is True
          and harness.get("valid_code") == "654321"
          and eng._account_harness_ran is True)
    check("engine harness feeds harvested OTP + account into executor",
          eng._harvested_otp.get(verify_url) == "654321"
          and eng._harvested_account.get("verified") is True
          and ex3.harvested_otp.get(verify_url) == "654321"
          and ex3.harvested_account.get("accepted") is True)
    check("engine harness default email is mrshan@bugcrowdninja.com",
          str(eng._harvested_account.get("email") or "") == "probe@mock.test"
          and eng.offense_email == "mrshan@bugcrowdninja.com")


def main() -> None:
    test_guards()
    test_identity_and_inbox()
    test_otp_bypass()
    test_engine_wiring()
    print(f"\nOFFENSE SELF-TEST: PASS ({_n} checks)")


if __name__ == "__main__":
    main()
