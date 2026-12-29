"""Authenticated crawling for the autonomous engine.

Given one or more *test identities* (a session token / cookie, or form-login
credentials the operator supplied), establish an authenticated HTTP session and
crawl protected areas of an in-scope target so that URLs, forms and API
endpoints that only appear behind a login feed back into the assessment
pipeline (parameter inventory, URL intel, SQLi/XSS/authz validation, and the
coordinator's discovery queue).

Design notes
------------
* **No new hard dependency.** The crawl runs on the existing ``requests`` stack
  via :mod:`recon.spider`, which already accepts an injected session and is
  scope-aware. Authentication is applied to a fresh recording, scope-guarded
  session built by the caller, so other (unauthenticated) capabilities are
  never tainted.
* **Playwright is optional.** If ``playwright`` is installed *and* an identity
  opts into JS rendering (``render_js: true``), a headless render pass can
  augment discovery for SPA targets. When it is absent (the common case) the
  module degrades honestly to the HTTP crawl and reports
  ``playwright_available: false`` — it never fabricates coverage it did not
  achieve. A ``render_fn`` may also be injected for offline testing.
* **Scope + safety.** Every login URL / form action is scope-checked before a
  request is sent; the crawler itself skips logout and other state-changing
  routes. Secret material (passwords, tokens, cookies) is never written to the
  returned evidence — :func:`recon.validation.redact` masks it.

AUTHORIZED SECURITY TESTING ONLY. Credentials are used solely against the
operator-authorized, in-scope target.
"""

from __future__ import annotations

import importlib.util
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

try:  # pragma: no cover - requests is a hard runtime dep of the app
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore

from . import spider as spider_mod
from . import validation as validation_mod

__all__ = ["run", "apply_identity", "form_login", "register",
           "verify_authenticated", "establish"]

MAX_IDENTITIES = 3
DEFAULT_MAX_PAGES = 60
DEFAULT_MAX_DEPTH = 3

_HIDDEN_RX = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?hidden[\"']?[^>]*>", re.I)
_INPUT_RX = re.compile(r"<input\b[^>]*>", re.I)
_FORM_ACTION_RX = re.compile(r"<form\b[^>]*\baction\s*=\s*[\"']?([^\"'\s>]+)", re.I)
# Common self-service signup paths, tried (in scope) when only a login_url is known.
_REGISTER_PATHS = ("/register", "/signup", "/sign-up", "/users/new",
                   "/account/register", "/auth/register", "/api/register",
                   "/api/signup", "/api/auth/register")


def _attr(tag: str, name: str) -> str:
    """Return the value of HTML attribute ``name`` within a single tag string."""
    for pat in (
        r'\b' + re.escape(name) + r'\s*=\s*"([^"]*)"',
        r"\b" + re.escape(name) + r"\s*=\s*'([^']*)'",
        r'\b' + re.escape(name) + r'\s*=\s*([^\s">]+)',
    ):
        m = re.search(pat, tag, re.I)
        if m:
            return m.group(1)
    return ""


def _hidden_fields(html: str) -> dict[str, str]:
    """Extract ``name=value`` pairs from hidden inputs (carries CSRF tokens)."""
    out: dict[str, str] = {}
    for tag in _HIDDEN_RX.findall(html or ""):
        name = _attr(tag, "name")
        if name:
            out[name] = _attr(tag, "value")
    return out


def _scope_ok(scope: Any, url: str) -> bool:
    if not url:
        return False
    if scope is None:
        return True
    checker = getattr(scope, "is_host_in_scope", None) or getattr(scope, "is_in_scope", None)
    if checker is None:
        return True
    try:
        ok, _ = checker(url)
        return bool(ok)
    except Exception:
        return False


def _playwright_available() -> bool:
    try:
        return importlib.util.find_spec("playwright") is not None
    except Exception:  # pragma: no cover
        return False


# --------------------------------------------------------------------------- auth
def apply_identity(session: Any, identity: dict) -> list[str]:
    """Apply an identity's token / cookie auth material to ``session`` in place.

    Returns the list of auth methods applied (``header-auth``, ``cookie-auth``,
    ``bearer-auth``). Mutates only the given session.
    """
    methods: list[str] = []
    headers = identity.get("headers")
    if isinstance(headers, dict) and headers:
        session.headers.update({str(k): str(v) for k, v in headers.items()})
        methods.append("header-auth")
    cookies = identity.get("cookies")
    if isinstance(cookies, dict) and cookies:
        for k, v in cookies.items():
            try:
                session.cookies.set(str(k), str(v))
            except Exception:
                pass
        methods.append("cookie-auth")
    token = identity.get("token") or identity.get("bearer")
    if token and "header-auth" not in methods:
        tv = str(token)
        session.headers["Authorization"] = tv if tv.lower().startswith("bearer ") else f"Bearer {tv}"
        methods.append("bearer-auth")
    return methods


def form_login(session: Any, identity: dict, *, scope: Any = None,
               timeout: float = 8.0, verify: bool = False) -> dict:
    """Perform a best-effort CSRF-aware form login if the identity configures one.

    Needs ``login_url`` + ``username`` + ``password``. Optional overrides:
    ``username_field`` (default ``username``), ``password_field`` (default
    ``password``), ``form_action``, ``extra_fields``. The password is sent only
    in the POST body and never appears in the returned evidence.
    """
    login_url = identity.get("login_url")
    username = identity.get("username")
    password = identity.get("password")
    if not (login_url and username is not None and password is not None):
        return {"attempted": False}
    if not _scope_ok(scope, login_url):
        return {"attempted": True, "ok": False, "method": "form-login",
                "note": "login_url out of scope - skipped"}

    hidden: dict[str, str] = {}
    action = identity.get("form_action") or login_url
    try:
        r = session.get(login_url, timeout=timeout, verify=verify)
        html = r.text or ""
        hidden = _hidden_fields(html)
        if not identity.get("form_action"):
            m = _FORM_ACTION_RX.search(html)
            if m:
                action = urljoin(r.url, m.group(1))
    except Exception as exc:
        return {"attempted": True, "ok": False, "method": "form-login",
                "note": f"login page fetch failed: {type(exc).__name__}"}

    if not _scope_ok(scope, action):
        action = login_url

    ufield = identity.get("username_field") or "username"
    pfield = identity.get("password_field") or "password"
    data: dict[str, str] = dict(hidden)
    data[str(ufield)] = str(username)
    data[str(pfield)] = str(password)
    extra = identity.get("extra_fields")
    if isinstance(extra, dict):
        data.update({str(k): str(v) for k, v in extra.items()})

    try:
        resp = session.post(action, data=data, timeout=timeout, verify=verify, allow_redirects=True)
    except Exception as exc:
        return {"attempted": True, "ok": False, "method": "form-login",
                "note": f"login POST failed: {type(exc).__name__}"}

    ok = resp.status_code < 400
    return {
        "attempted": True,
        "ok": ok,
        "method": "form-login",
        "status": resp.status_code,
        "evidence": validation_mod.redact(f"POST {action} -> HTTP {resp.status_code}"),
    }


def _form_inputs(html: str) -> list[dict[str, str]]:
    """Return ``[{name, type}]`` for every named ``<input>`` in ``html``."""
    out: list[dict[str, str]] = []
    for tag in _INPUT_RX.findall(html or ""):
        name = _attr(tag, "name")
        if name:
            out.append({"name": name, "type": (_attr(tag, "type") or "text").lower()})
    return out


def _pick_input(inputs: list[dict[str, str]], keywords: tuple[str, ...]) -> str:
    """First input whose name contains any keyword (case-insensitive)."""
    for inp in inputs:
        name = inp.get("name", "")
        low = name.lower()
        if any(k in low for k in keywords):
            return name
    return ""


def _register_candidates(login_url: str) -> list[str]:
    """Derive likely signup URLs from a login_url's origin."""
    if not login_url:
        return []
    try:
        s = urlsplit(login_url)
        if not (s.scheme and s.netloc):
            return []
        origin = f"{s.scheme}://{s.netloc}"
    except Exception:
        return []
    return [origin + p for p in _REGISTER_PATHS]


def register(session: Any, identity: dict, *, scope: Any = None,
             timeout: float = 8.0, verify: bool = False) -> dict:
    """Best-effort CSRF-aware self-registration (account signup) for one identity.

    Runs only when the identity opts in with ``register: true`` or a
    ``register_url`` — creating a local account on the in-scope target so
    authenticated testing can proceed without pre-provisioned credentials.
    Needs a ``username`` (or ``email``) plus a ``password``. Optional overrides:
    ``register_url``, ``register_action``, ``username_field``, ``email_field``,
    ``password_field``, ``confirm_password_field``, ``extra_register_fields``.
    Confirm-password and hidden CSRF fields are filled from the signup page when
    present. The password is never echoed in the returned evidence. Mutates only
    the given session (a successful signup that auto-logs-in leaves its cookie).
    """
    if not (identity.get("register") or identity.get("register_url")):
        return {"attempted": False}
    username = identity.get("username") or identity.get("email")
    email = identity.get("email")
    password = identity.get("password")
    if not (username and password is not None):
        return {"attempted": True, "ok": False, "method": "register",
                "note": "register needs a username/email and password"}

    reg_url = identity.get("register_url")
    candidates = [reg_url] if reg_url else _register_candidates(identity.get("login_url") or "")
    candidates = [u for u in candidates if u and _scope_ok(scope, u)]
    if not candidates:
        return {"attempted": True, "ok": False, "method": "register",
                "note": "no in-scope register_url (set register_url or an in-scope login_url)"}

    last: dict[str, Any] = {"attempted": True, "ok": False, "method": "register",
                            "note": "no signup form reached"}
    for url in candidates:
        hidden: dict[str, str] = {}
        inputs: list[dict[str, str]] = []
        action = identity.get("register_action") or url
        try:
            r = session.get(url, timeout=timeout, verify=verify)
        except Exception as exc:
            last = {"attempted": True, "ok": False, "method": "register",
                    "note": f"signup page fetch failed: {type(exc).__name__}"}
            continue
        html = r.text or ""
        if r.status_code >= 400:
            last = {"attempted": True, "ok": False, "method": "register",
                    "status": r.status_code, "note": f"signup page HTTP {r.status_code}"}
            continue
        hidden = _hidden_fields(html)
        inputs = _form_inputs(html)
        if not identity.get("register_action"):
            m = _FORM_ACTION_RX.search(html)
            if m:
                action = urljoin(r.url, m.group(1))
        if not _scope_ok(scope, action):
            action = url

        data: dict[str, str] = dict(hidden)
        ufield = (identity.get("username_field")
                  or _pick_input(inputs, ("username", "user", "login")) or "username")
        data[str(ufield)] = str(username)
        if email:
            efield = identity.get("email_field") or _pick_input(inputs, ("email", "mail"))
            if efield:
                data[str(efield)] = str(email)
        # Fill the password field plus any confirm-password field on the form.
        pw_targets: list[str] = []
        if identity.get("password_field"):
            pw_targets.append(str(identity["password_field"]))
            if identity.get("confirm_password_field"):
                pw_targets.append(str(identity["confirm_password_field"]))
        else:
            pw_inputs = [i["name"] for i in inputs if i["type"] == "password"]
            pw_targets = pw_inputs or ["password"]
        for name in pw_targets:
            data[str(name)] = str(password)
        extra = identity.get("extra_register_fields") or identity.get("register_fields")
        if isinstance(extra, dict):
            data.update({str(k): str(v) for k, v in extra.items()})

        try:
            resp = session.post(action, data=data, timeout=timeout, verify=verify,
                                allow_redirects=True)
        except Exception as exc:
            last = {"attempted": True, "ok": False, "method": "register",
                    "note": f"signup POST failed: {type(exc).__name__}"}
            continue
        body = (resp.text or "")[:4000]
        failure = identity.get("register_failure")
        ok = resp.status_code < 400 and not (failure and failure in body)
        result = {
            "attempted": True, "ok": bool(ok), "method": "register",
            "status": resp.status_code, "url": action, "created": bool(ok),
            "evidence": validation_mod.redact(f"POST {action} -> HTTP {resp.status_code}"),
        }
        if ok:
            return result
        last = result
    return last


def verify_authenticated(session: Any, identity: dict, *, scope: Any = None,
                         timeout: float = 8.0, verify: bool = False) -> tuple[bool, str]:
    """Confirm the session is authenticated by fetching ``verify_url``.

    Optional markers: ``success`` (substring that must be present) and
    ``failure`` (substring that must be absent). With no ``verify_url`` the
    caller's auth material is trusted optimistically and the note says so.
    """
    vurl = identity.get("verify_url")
    if not vurl:
        return True, "no verify_url configured; trusting supplied auth material"
    if not _scope_ok(scope, vurl):
        return True, "verify_url out of scope - skipped verification"
    try:
        r = session.get(vurl, timeout=timeout, verify=verify)
    except Exception as exc:
        return False, f"verify_url fetch failed: {type(exc).__name__}"
    body = r.text or ""
    failure = identity.get("failure")
    success = identity.get("success")
    if failure and failure in body:
        return False, "failure marker present on verify_url"
    if success and success not in body:
        return False, "success marker absent on verify_url"
    if r.status_code in (401, 403):
        return False, f"verify_url returned HTTP {r.status_code}"
    return True, f"verify_url HTTP {r.status_code}"


def establish(make_session: Callable[[], Any], identity: dict, *, scope: Any = None,
              timeout: float = 8.0, verify: bool = False) -> tuple[Any, dict]:
    """Build an authenticated session for one identity and describe the result."""
    session = make_session()
    methods = apply_identity(session, identity)
    # Self-registration first (opt-in): create the account so the login below —
    # or an auto-login signup that sets its own cookie — can authenticate it.
    reg = register(session, identity, scope=scope, timeout=timeout, verify=verify)
    if reg.get("attempted") and reg.get("ok"):
        methods.append("register")
    login = form_login(session, identity, scope=scope, timeout=timeout, verify=verify)
    if login.get("attempted") and login.get("ok"):
        methods.append("form-login")

    has_material = bool(methods) or bool(login.get("ok")) or bool(reg.get("ok"))
    if has_material:
        authed, note = verify_authenticated(session, identity, scope=scope, timeout=timeout, verify=verify)
    else:
        authed, note = False, "no usable auth material (no headers/cookies/token and no successful login)"

    record: dict[str, Any] = {
        "name": identity.get("name") or identity.get("role") or "identity",
        "role": identity.get("role"),
        "methods": methods,
        "authenticated": bool(authed) and has_material,
        "verify_note": note,
    }
    if login.get("attempted"):
        record["login"] = {k: login[k] for k in ("ok", "status", "note", "evidence") if k in login}
    if reg.get("attempted"):
        record["register"] = {k: reg[k] for k in ("ok", "status", "note", "evidence", "created") if k in reg}
    return session, record


# ------------------------------------------------------------------------- crawl
def crawl_identity(identity: dict, seeds: list[str], *, make_session: Callable[[], Any],
                   scope: Any = None, baseline_urls: set[str] | None = None,
                   max_pages: int = DEFAULT_MAX_PAGES, max_depth: int = DEFAULT_MAX_DEPTH,
                   timeout: float = 8.0, verify: bool = False, rate_limit: float = 3.0,
                   cancel: Callable[[], bool] | None = None,
                   render_fn: Callable[[list[str], Any, Any], list[str]] | None = None) -> dict:
    """Authenticate as ``identity`` then crawl ``seeds`` with that session."""
    session, record = establish(make_session, identity, scope=scope, timeout=timeout, verify=verify)
    report: dict[str, Any] = {}
    new_urls: list[str] = []
    new_forms: list[dict] = []
    base = set(baseline_urls or [])

    if record.get("authenticated"):
        try:
            report = spider_mod.run(
                seeds, scope=scope, session=session,
                max_pages=max_pages, max_depth=max_depth,
                timeout=timeout, verify=verify, rate_limit=rate_limit,
                respect_robots=True, skip_stateful=True, cancel=cancel,
            )
        except Exception as exc:
            report = {"error": f"{type(exc).__name__}: {exc}"[:200], "urls": [], "forms": []}
        for u in report.get("urls") or []:
            if u not in base:
                new_urls.append(u)
        new_forms = list(report.get("forms") or [])

        # Optional JS render pass (injected fn for tests, else Playwright if present).
        rfn = render_fn
        if rfn is None and identity.get("render_js") and _playwright_available():
            rfn = _render_with_playwright  # pragma: no cover
        if rfn is not None and identity.get("render_js"):
            try:
                rendered = rfn(seeds, session, scope) or []
            except Exception:
                rendered = []
            seen_new = set(new_urls) | base
            for u in rendered:
                if u not in seen_new and _scope_ok(scope, u):
                    seen_new.add(u)
                    new_urls.append(u)
            if rendered:
                record["render_js"] = True

    return {
        "identity": record,
        "spider": report,
        "new_urls": new_urls,
        "new_forms": new_forms,
        "pages": int(report.get("pages_crawled") or 0),
    }


def run(identities: list[dict] | None, seeds: list[str] | str, *,
        make_session: Callable[[], Any], scope: Any = None,
        baseline_urls: list[str] | set[str] | None = None,
        max_pages: int = DEFAULT_MAX_PAGES, max_depth: int = DEFAULT_MAX_DEPTH,
        timeout: float = 8.0, verify: bool = False, rate_limit: float = 3.0,
        cancel: Callable[[], bool] | None = None,
        render_fn: Callable[[list[str], Any, Any], list[str]] | None = None) -> dict:
    """Authenticate as each identity and crawl, returning merged discovery.

    The result is additive discovery for the caller to fold into its spider
    report; it never contains secrets. When no identities are configured the
    call is a no-op that reports ``ran: false`` with a reason.
    """
    pw = _playwright_available()
    if requests is None:  # pragma: no cover
        return {"supported": False, "ran": False, "reason": "requests not installed",
                "identities": [], "new_urls": [], "new_forms": [], "pages_behind_auth": 0,
                "authenticated_count": 0, "playwright_available": pw}

    idents = [i for i in (identities or []) if isinstance(i, dict)][:MAX_IDENTITIES]
    if not idents:
        return {"supported": True, "ran": False, "reason": "no test identities configured",
                "identities": [], "new_urls": [], "new_forms": [], "pages_behind_auth": 0,
                "authenticated_count": 0, "playwright_available": pw}

    seed_list = [seeds] if isinstance(seeds, str) else list(seeds or [])
    seen: set[str] = set(baseline_urls or [])
    records: list[dict] = []
    crawls: list[dict] = []
    all_new: list[str] = []
    all_forms: list[dict] = []
    pages_total = 0

    for ident in idents:
        if cancel and cancel():
            break
        res = crawl_identity(
            ident, seed_list, make_session=make_session, scope=scope,
            baseline_urls=seen, max_pages=max_pages, max_depth=max_depth,
            timeout=timeout, verify=verify, rate_limit=rate_limit,
            cancel=cancel, render_fn=render_fn,
        )
        record = res["identity"]
        records.append(record)
        crawls.append({
            "name": record.get("name"),
            "role": record.get("role"),
            "authenticated": record.get("authenticated"),
            "methods": record.get("methods"),
            "verify_note": record.get("verify_note"),
            "new_url_count": len(res["new_urls"]),
            "pages": res["pages"],
        })
        for u in res["new_urls"]:
            if u not in seen:
                seen.add(u)
                all_new.append(u)
        all_forms.extend(res["new_forms"])
        pages_total += res["pages"]

    return {
        "supported": True,
        "ran": True,
        "identities": records,
        "crawls": crawls,
        "new_urls": all_new,
        "new_forms": all_forms,
        "pages_behind_auth": pages_total,
        "authenticated_count": sum(1 for c in crawls if c.get("authenticated")),
        "playwright_available": pw,
    }


def _render_with_playwright(seeds: list[str], session: Any, scope: Any = None, *,
                            timeout_ms: int = 10000) -> list[str]:  # pragma: no cover
    """Optional headless render pass for SPA targets (only if Playwright present).

    Carries the authenticated session's cookies and Authorization header into a
    headless Chromium context, visits each seed, and returns in-scope anchor
    hrefs discovered after rendering. Fully defensive: any failure returns [].
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return []
    found: list[str] = []
    try:
        cookies = []
        for c in getattr(session, "cookies", []):
            if getattr(c, "domain", ""):
                cookies.append({"name": c.name, "value": c.value,
                                "domain": c.domain, "path": c.path or "/"})
        auth_hdr = {k: v for k, v in getattr(session, "headers", {}).items()
                    if k.lower() == "authorization"}
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True, extra_http_headers=auth_hdr)
            try:
                if cookies:
                    ctx.add_cookies(cookies)
            except Exception:
                pass
            page = ctx.new_page()
            for seed in seeds[:5]:
                try:
                    page.goto(seed, timeout=timeout_ms, wait_until="networkidle")
                    page.wait_for_timeout(400)
                    hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
                    for h in hrefs or []:
                        if _scope_ok(scope, h):
                            found.append(h)
                except Exception:
                    continue
            browser.close()
    except Exception:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for u in found:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out
