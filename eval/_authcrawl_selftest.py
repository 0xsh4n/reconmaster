"""Self-test for the self-registration path in recon.authcrawl.

Fully offline/deterministic — no model, network or engine. A FakeSession models
a target that starts with NO accounts: login fails until the account is
registered. Exercises CSRF-aware signup (register), field mapping (username /
email / password + confirm), candidate-URL derivation, and establish() ordering
(register -> form-login -> verify_url) so authenticated testing works without
pre-provisioned credentials.

    python -m eval._authcrawl_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import authcrawl  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


class _Resp:
    def __init__(self, status, text, url):
        self.status_code = status
        self.text = text
        self.url = url


class _Cookies:
    def __init__(self):
        self._d = {}

    def set(self, k, v):
        self._d[str(k)] = str(v)

    def get(self, k, default=None):
        return self._d.get(k, default)


class FakeSession:
    """A signup+login target with an initially-empty account store."""

    _REG_FORM = ("<form action='/register' method='post'>"
                 "<input type='hidden' name='csrf_token' value='T'>"
                 "<input name='username'><input type='email' name='email'>"
                 "<input type='password' name='password'>"
                 "<input type='password' name='confirm_password'></form>")
    _LOGIN_FORM = ("<form action='/login' method='post'>"
                   "<input type='hidden' name='csrf_token' value='L'>"
                   "<input name='username'><input type='password' name='password'></form>")

    def __init__(self):
        self.cookies = _Cookies()
        self.headers = {}
        self.posts = []
        self.accounts = set()

    def get(self, url, **kw):
        if url.endswith("/register"):
            return _Resp(200, self._REG_FORM, url)
        if url.endswith("/login"):
            return _Resp(200, self._LOGIN_FORM, url)
        if url.endswith("/account"):
            who = self.cookies.get("session")
            return _Resp(200, f"Signed in as {who}", url) if who else _Resp(401, "Please log in", url)
        return _Resp(404, "", url)

    def post(self, url, data=None, json=None, **kw):
        payload = data if data is not None else (json or {})
        self.posts.append((url, dict(payload)))
        if url.endswith("/register"):
            user = payload.get("username") or payload.get("email")
            self.accounts.add(str(user))
            return _Resp(201, "created", url)
        if url.endswith("/login"):
            user = payload.get("username") or payload.get("email")
            if str(user) in self.accounts:
                self.cookies.set("session", str(user))
                return _Resp(200, "ok", url)
            return _Resp(401, "invalid credentials", url)
        return _Resp(404, "", url)


# ════════════════════════════════════════════ helpers
check(authcrawl._pick_input([{"name": "user_login", "type": "text"}], ("username", "user", "login")) == "user_login",
      "_pick_input matches on substring")
check(authcrawl._pick_input([{"name": "q", "type": "text"}], ("username",)) == "", "_pick_input no match -> ''")
cands = authcrawl._register_candidates("https://t.example/login")
check("https://t.example/register" in cands and "https://t.example/signup" in cands, "candidate derivation")
check(authcrawl._register_candidates("") == [], "no login_url -> no candidates")

inputs = authcrawl._form_inputs(FakeSession._REG_FORM)
names = {i["name"] for i in inputs}
check({"csrf_token", "username", "email", "password", "confirm_password"} <= names, "_form_inputs finds all named inputs")
check(sum(1 for i in inputs if i["type"] == "password") == 2, "_form_inputs reports both password inputs")

# ════════════════════════════════════════════ register(): opt-in + field mapping
ident = {"name": "alice", "login_url": "http://t/login", "register_url": "http://t/register",
         "register": True, "verify_url": "http://t/account", "success": "Signed in as",
         "username": "alice", "email": "alice@t", "password": "Passw0rd!"}

check(authcrawl.register(FakeSession(), {"username": "x", "password": "y"}) == {"attempted": False},
      "register not attempted without opt-in")

s = FakeSession()
reg = authcrawl.register(s, ident, scope=None)
check(reg.get("ok") and reg.get("created"), "register succeeds (HTTP 201)")
check("alice" in s.accounts, "account was created on the target")
posted = s.posts[-1][1]
check(posted.get("csrf_token") == "T", "CSRF hidden field carried into signup POST")
check(posted.get("username") == "alice" and posted.get("email") == "alice@t", "username + email mapped")
check(posted.get("password") == "Passw0rd!" and posted.get("confirm_password") == "Passw0rd!",
      "password AND confirm-password both filled")
check("Passw0rd!" not in reg.get("evidence", ""), "password never echoed in evidence")

# ════════════════════════════════════════════ establish(): register -> login -> verify
sess, rec = authcrawl.establish(FakeSession, ident, scope=None)
check(rec["methods"] == ["register", "form-login"], f"establish order register then login: {rec['methods']}")
check(rec["authenticated"] is True, "establish authenticates after self-registration")
check(rec.get("register", {}).get("ok") and rec.get("login", {}).get("ok"), "both register and login recorded ok")
check(sess.cookies.get("session") == "alice", "authenticated session carries the login cookie")

# ════════════════════════════════════════════ negative: no opt-in, no account -> login fails
plain = {"name": "nobody", "login_url": "http://t/login", "verify_url": "http://t/account",
         "username": "ghost", "password": "pw"}
_, rec2 = authcrawl.establish(FakeSession, plain, scope=None)
check(rec2["authenticated"] is False, "login without an account (and no register) fails")
check("register" not in rec2, "register not recorded when not opted in")

# ════════════════════════════════════════════ scope gate
denied = dict(ident)
scope_block = type("S", (), {"is_host_in_scope": staticmethod(lambda u: (False, "out"))})()
rb = authcrawl.register(FakeSession(), denied, scope=scope_block)
check(rb.get("attempted") and not rb.get("ok"), "out-of-scope register_url is refused")

print(f"authcrawl self-test PASS ({CHECKS} asserts)")
