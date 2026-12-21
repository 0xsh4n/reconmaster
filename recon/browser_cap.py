"""First-class headless-browser capability for the agentic loop (Phase 4).

Raw ``requests`` sees only the server's first response. A modern app renders its
real surface in JavaScript: client-side routes, DOM-injected content, XHR/fetch
traffic, and DOM-based XSS sinks that never appear in the initial HTML. This
module gives the ReAct brain two Playwright-backed primitives:

* :func:`render` — load ONE in-scope URL in headless Chromium, run its JS, and
  return the post-render DOM, the page's OWN network traffic, console/page
  errors, links, forms and scripts. This is the agent's "eyes" on the JS/SPA
  surface. Non-destructive: a GET navigation only.

* :func:`dom_xss_probe` — execution-confirmed DOM/reflected XSS. A sentinel
  ``window.__btxhit(token)`` is installed before any page script runs; crafted
  payloads carrying a unique token are injected into query parameters and the
  URL fragment. If the browser actually *executes* an injected handler, the
  token lands in ``window.__btx_hits`` — machine-checkable proof that the markup
  ran, not merely that it was reflected. No callback, no proof.

Design: no engine imports. A scope predicate and plain args go in; a plain dict
comes out — so the heavy Playwright paths are isolated and the decision logic is
unit-testable offline. Playwright is OPTIONAL; when it is absent every entry
point returns ``{"available": False, ...}`` and the caller moves on honestly
(never a false negative dressed as a pass). Nothing here raises to the caller
except on clearly invalid arguments.
"""

from __future__ import annotations

import uuid
from typing import Callable
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit

try:  # Playwright is optional at import time.
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover - exercised only when Playwright is absent
    sync_playwright = None  # type: ignore

__all__ = ["playwright_available", "render", "dom_xss_probe",
           "xss_probe_payloads", "build_injections", "decide_dom_xss",
           "extract_routes"]

# Bounds — a single agentic step must stay cheap and never hang the loop.
_MAX_LINKS = 120
_MAX_REQUESTS = 200
_MAX_CONSOLE = 60
_MAX_FORMS = 40
_MAX_INPUTS = 30
_MAX_INJECTIONS = 24
_DOM_TEXT_CAP = 6000
_HTML_CAP = 8000

_SKIP_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dmg",
)

# Common names of parameters whose value is reflected into the page, worth a
# DOM-XSS probe even when the model does not name one explicitly.
_REFLECTED_PARAM_NAMES = (
    "q", "s", "search", "query", "keyword", "term", "name", "msg", "message",
    "error", "err", "lang", "redirect", "return", "returnurl", "url", "next",
    "ref", "callback", "id", "page", "title", "comment", "text", "input",
)

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 BountrexAgentBrowser")

# Installed before any page script runs, in every frame: the sentinel an
# injected payload calls to prove it executed. Kept tiny and side-effect free.
_SENTINEL_INIT = (
    "window.__btx_hits = window.__btx_hits || [];"
    "window.__btxhit = function(t){ try { window.__btx_hits.push(String(t)); } "
    "catch(e){} };"
)


def playwright_available() -> bool:
    """True when the Playwright Python package is importable in this process.

    Note: this does not guarantee a browser binary is installed — a launch can
    still fail, which :func:`render`/:func:`dom_xss_probe` report honestly in
    their ``error`` field rather than raising.
    """
    return sync_playwright is not None


# --------------------------------------------------------------- pure helpers
def _token(n: int = 10) -> str:
    return "btx" + uuid.uuid4().hex[:n]


# Context-spanning payload templates, one per common injection context: HTML
# element breakout (img/svg), double- and single-quoted attribute/script-string
# breakout, and a raw handler for sinks that drop the value straight into
# innerHTML/eval. ``{call}`` is the sentinel invocation. Execution — not mere
# reflection — is what the sentinel records.
_PAYLOAD_TEMPLATES = (
    '"><img src=x onerror="{call}">',
    '"><svg onload="{call}">',
    "'><img src=x onerror='{call}'>",
    '";{call};//',
    "';{call};//",
    "<img src=x onerror={call}>",
)


def _render_payload(token: str, template: str) -> str:
    return template.format(call=f"window.__btxhit('{token}')")


def xss_probe_payloads(token: str) -> list[str]:
    """The context-spanning payloads that each call the sentinel with ``token``."""
    return [_render_payload(token, t) for t in _PAYLOAD_TEMPLATES]


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qs(parts.query, keep_blank_values=True)
    query[param] = [value]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       urlencode(query, doseq=True), parts.fragment))


def _with_fragment(url: str, value: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       parts.query, value))


def _split_hash(fragment: str) -> tuple[str, str]:
    """A SPA fragment like '/search?q=1' -> ('/search', 'q=1')."""
    path, sep, query = (fragment or "").partition("?")
    return path, (query if sep else "")


def _with_hash_param(url: str, param: str, value: str) -> str:
    """Set a param INSIDE the URL fragment, preserving the client route.

    e.g. (_, 'q', PAYLOAD) on 'http://h/#/search?q=1' -> '.../#/search?q=PAYLOAD'.
    This is how a hash-routed SPA sink (Juice Shop's `#/search?q=`) is reached —
    the value lives in the fragment, never in the server query string.
    """
    parts = urlsplit(url)
    hpath, hquery = _split_hash(parts.fragment)
    q = parse_qs(hquery, keep_blank_values=True)
    q[param] = [value]
    new_frag = hpath + "?" + urlencode(q, doseq=True)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       parts.query, new_frag))


def extract_routes(hrefs) -> list[str]:
    """Pull client-side route paths out of hrefs/routerLinks (pure).

    A SPA's navigable surface hides in fragment routes (``#/search``,
    ``#/track-result``) and ``routerLink`` attributes, not in server paths. This
    returns the deduped route paths so the brain sees them as probe targets that
    plain ``<a href>`` discovery and raw HTTP would miss.
    """
    routes: list[str] = []
    seen: set[str] = set()
    for h in hrefs or []:
        h = str(h or "")
        frag = h.split("#", 1)[1] if "#" in h else (h if h.startswith("/") else "")
        if not frag.startswith("/"):
            continue
        route = frag.split("?", 1)[0].rstrip("/") or "/"
        if route not in seen:
            seen.add(route)
            routes.append(route)
        if len(routes) >= 40:
            break
    return routes


def build_injections(url: str, params: list[str] | None,
                     token_fn: Callable[[], str] = _token) -> list[dict]:
    """Enumerate concrete DOM-XSS test navigations for ``url`` (pure).

    Injects into each candidate query parameter (those named by the caller, the
    URL's own query keys, and common reflected-parameter names that already
    appear in the URL) and into the URL fragment (DOM-based routers). Each entry
    carries a unique token so a sentinel hit maps back to exactly one injection
    point. Capped at :data:`_MAX_INJECTIONS`.
    """
    parts = urlsplit(url)
    existing = list(parse_qs(parts.query, keep_blank_values=True).keys())
    wanted: list[str] = []
    for name in list(params or []) + existing:
        name = str(name).strip()
        if name and name not in wanted:
            wanted.append(name)
    # Only add generic reflected names that are ALREADY present in the query, so
    # we never fabricate parameters the endpoint does not use.
    for name in _REFLECTED_PARAM_NAMES:
        if name in existing and name not in wanted:
            wanted.append(name)

    injections: list[dict] = []
    for param in wanted:
        for template in _PAYLOAD_TEMPLATES:
            token = token_fn()
            payload = _render_payload(token, template)
            injections.append({
                "vector": "param", "where": param, "token": token,
                "payload": payload, "origin_url": url,
                "test_url": _with_param(url, param, payload),
            })
            if len(injections) >= _MAX_INJECTIONS:
                return injections
    # Hash-route params: a value inside a SPA fragment route (e.g. #/search?q=1).
    # These never reach the server query, so they are a distinct DOM-only sink.
    _hpath, _hquery = _split_hash(parts.fragment)
    hash_params: list[str] = []
    for name in list(parse_qs(_hquery, keep_blank_values=True).keys()) + list(params or []):
        name = str(name).strip()
        if name and name not in hash_params:
            hash_params.append(name)
    if _hquery or (parts.fragment.startswith("/") and params):
        for param in hash_params:
            for template in _PAYLOAD_TEMPLATES:
                token = token_fn()
                payload = _render_payload(token, template)
                injections.append({
                    "vector": "hash_param", "where": param, "token": token,
                    "payload": payload, "origin_url": url,
                    "test_url": _with_hash_param(url, param, payload),
                })
                if len(injections) >= _MAX_INJECTIONS:
                    return injections
    # Fragment injection (never sent to the server; pure DOM sink test).
    for template in _PAYLOAD_TEMPLATES[:3]:
        token = token_fn()
        payload = _render_payload(token, template)
        injections.append({
            "vector": "fragment", "where": "#", "token": token,
            "payload": payload, "origin_url": url,
            "test_url": _with_fragment(url, payload),
        })
        if len(injections) >= _MAX_INJECTIONS:
            break
    return injections


def decide_dom_xss(injections: list[dict], fired_tokens) -> list[dict]:
    """Map sentinel hits back to the injection points that executed (pure).

    ``fired_tokens`` is whatever the browser recorded in ``window.__btx_hits``.
    Returns one confirmed record per injection whose token fired — the
    machine-checkable DOM/reflected XSS proofs.
    """
    fired = {str(t) for t in (fired_tokens or [])}
    confirmed: list[dict] = []
    seen: set[tuple] = set()
    for inj in injections:
        if inj.get("token") in fired:
            key = (inj.get("vector"), inj.get("where"))
            if key in seen:
                continue
            seen.add(key)
            confirmed.append({
                "vector": inj.get("vector"), "where": inj.get("where"),
                "payload": inj.get("payload"), "origin_url": inj.get("origin_url"),
                "test_url": inj.get("test_url"), "token": inj.get("token"),
            })
    return confirmed


def _redact(text: str) -> str:
    """Best-effort secret redaction without importing the engine's validation.

    Falls back to a no-op if the shared redactor is unavailable, so this module
    keeps zero hard engine dependencies.
    """
    try:
        from . import validation as validation_mod
        return validation_mod.redact(text)
    except Exception:
        return text


def _skip_link(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except Exception:
        return True
    if parts.scheme not in ("http", "https"):
        return True
    return any((parts.path or "").lower().endswith(ext) for ext in _SKIP_EXT)


def shape_links(raw_links, in_scope: Callable[[str], bool], cap: int = _MAX_LINKS) -> list[str]:
    """Normalize, de-dupe and scope-filter anchors discovered on the page (pure)."""
    out: list[str] = []
    seen: set[str] = set()
    for link in raw_links or []:
        u = str(link or "").strip()
        if not u or _skip_link(u):
            continue
        if u in seen:
            continue
        if in_scope is not None and not in_scope(u):
            continue
        seen.add(u)
        out.append(u)
        if len(out) >= cap:
            break
    return out


# ------------------------------------------------------------- Playwright I/O
def _unavailable(url: str, extra: dict | None = None) -> dict:
    out = {"available": False, "url": url,
           "error": "Playwright is not installed in this environment",
           "note": ("Install the 'playwright' package and a Chromium binary to "
                    "enable browser rendering; the agent continues without it.")}
    if extra:
        out.update(extra)
    return out


def _launch(pw, headers: dict | None, in_scope: Callable[[str], bool],
            timeout: float):
    """Launch a scope-guarded headless Chromium context + page."""
    browser = pw.chromium.launch(headless=True)
    context = browser.new_context(ignore_https_errors=True, user_agent=_UA)
    if headers:
        context.set_extra_http_headers({str(k): str(v) for k, v in headers.items()})
    context.add_init_script(_SENTINEL_INIT)

    def on_route(route) -> None:
        # Never let a document navigation leave the authorized scope.
        try:
            req = route.request
            if (req.resource_type == "document" and req.is_navigation_request()
                    and in_scope is not None and not in_scope(req.url or "")):
                return route.abort()
        except Exception:
            pass
        try:
            return route.continue_()
        except Exception:
            pass

    context.route("**/*", on_route)
    page = context.new_page()
    page.set_default_timeout(int(timeout * 1000))
    return browser, context, page


def _goto(page, url: str, timeout: float) -> bool:
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=int(timeout * 1000))
        try:
            page.wait_for_load_state("networkidle", timeout=min(4000, int(timeout * 500)))
        except Exception:
            pass
        return True
    except Exception:
        return False


def render(url: str, *, in_scope: Callable[[str], bool],
           headers: dict | None = None, timeout: float = 15.0) -> dict:
    """Render one in-scope URL in headless Chromium and capture its surface.

    Returns a plain dict (never raises for a page-level failure): rendered DOM
    text + HTML excerpt, the page's own captured requests (XHR/fetch/document),
    console + page errors, discovered links/forms/scripts. ``available`` is
    False (with an honest ``error``) when Playwright or a browser binary is
    missing, or the navigation failed.
    """
    url = str(url or "").strip()
    if not url:
        raise RuntimeError("browser render requires a 'url'")
    if sync_playwright is None:
        return _unavailable(url)

    requests_seen: dict[tuple, dict] = {}
    console: list[dict] = []
    pw = browser = context = None
    try:
        pw = sync_playwright().start()
        browser, context, page = _launch(pw, headers, in_scope, timeout)

        def on_request(req) -> None:
            try:
                if in_scope is not None and not in_scope(req.url):
                    return
                if len(requests_seen) >= _MAX_REQUESTS:
                    return
                requests_seen[(req.method.upper(), req.url)] = {
                    "method": req.method.upper(), "url": req.url[:300],
                    "type": req.resource_type, "status": ""}
            except Exception:
                pass

        def on_response(resp) -> None:
            try:
                row = requests_seen.get((resp.request.method.upper(), resp.url))
                if row is not None:
                    row["status"] = resp.status
            except Exception:
                pass

        def on_console(msg) -> None:
            try:
                if msg.type in ("error", "warning") and len(console) < _MAX_CONSOLE:
                    console.append({"type": msg.type, "text": str(msg.text)[:300]})
            except Exception:
                pass

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("console", on_console)
        page.on("pageerror", lambda exc: console.append(
            {"type": "pageerror", "text": str(exc)[:300]})
            if len(console) < _MAX_CONSOLE else None)

        if not _goto(page, url, timeout):
            return _unavailable(url, {"available": True, "error": "navigation failed",
                                      "note": "the page could not be loaded in the browser"})
        final_url = url
        try:
            final_url = page.url or url
        except Exception:
            pass
        status = 0
        for row in requests_seen.values():
            if row.get("type") == "document" and isinstance(row.get("status"), int):
                status = row["status"]
                break
        title = dom_text = html = ""
        links: list[str] = []
        forms: list[dict] = []
        try:
            title = str(page.title())[:160]
        except Exception:
            pass
        try:
            dom_text = str(page.inner_text("body"))[:_DOM_TEXT_CAP]
        except Exception:
            pass
        try:
            html = str(page.content())[:_HTML_CAP]
        except Exception:
            pass
        try:
            links = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)") or []
        except Exception:
            pass
        raw_hrefs: list[str] = []
        try:
            # Fragment routes hide in href="#/..." AND in Angular/Vue routerLink
            # attributes, which http_get and plain <a href> discovery miss.
            raw_hrefs = page.eval_on_selector_all(
                "a[href], [routerLink], [router-link], [ng-reflect-router-link]",
                """els => els.map(e => e.getAttribute('href')
                    || e.getAttribute('routerLink')
                    || e.getAttribute('router-link')
                    || e.getAttribute('ng-reflect-router-link') || '')""") or []
        except Exception:
            pass
        try:
            forms = page.eval_on_selector_all(
                "form",
                """els => els.map(f => ({
                    action: f.action || location.href,
                    method: (f.method || 'get').toUpperCase(),
                    params: Array.from(f.elements).filter(e => e.name)
                        .map(e => e.name).slice(0, 20)
                }))""") or []
        except Exception:
            pass
        inputs: list[dict] = []
        try:
            # Text-like inputs are the hands-on DOM-XSS targets (search/query boxes
            # whose value a SPA reflects back into the page).
            inputs = page.eval_on_selector_all(
                "input, textarea",
                """els => els.map(e => ({
                    name: e.name || '', id: e.id || '',
                    type: (e.getAttribute('type') || e.tagName).toLowerCase(),
                    placeholder: (e.placeholder || '').slice(0, 60)
                }))""") or []
        except Exception:
            pass
        text_like = {"text", "search", "url", "email", "textarea", "", "query"}
        inputs = [i for i in inputs if isinstance(i, dict)
                  and i.get("type") in text_like
                  and (i.get("name") or i.get("id") or i.get("placeholder"))][:_MAX_INPUTS]
        routes = extract_routes(list(links) + list(raw_hrefs))
        scripts = [r["url"] for r in requests_seen.values() if r.get("type") == "script"][:60]
        return {
            "available": True,
            "url": url,
            "final_url": str(final_url)[:300],
            "status": status,
            "title": title,
            "dom_text": _redact(dom_text),
            "dom_text_truncated": len(dom_text) >= _DOM_TEXT_CAP,
            "html_excerpt": _redact(html),
            "links": shape_links(links, in_scope),
            "routes": routes,
            "inputs": inputs,
            "forms": [f for f in forms if isinstance(f, dict)][:_MAX_FORMS],
            "requests": list(requests_seen.values())[:_MAX_REQUESTS],
            "console": console[:_MAX_CONSOLE],
            "scripts": scripts,
            "note": ("Post-JavaScript render. `routes` are client-side (hash) routes and "
                     "`inputs` are text fields the app reflects — feed a reflected param on "
                     "a route (e.g. `<root>#/search?q=TEST`) to dom_xss_probe. `requests` is "
                     "the browser's own traffic; `console` pageerrors can signal client faults."),
        }
    except Exception as exc:  # noqa: BLE001 - report, never crash the loop
        return _unavailable(url, {"available": True,
                                  "error": f"{type(exc).__name__}: {exc}"[:300]})
    finally:
        for closer in (lambda: context and context.close(),
                       lambda: browser and browser.close(),
                       lambda: pw and pw.stop()):
            try:
                closer()
            except Exception:
                pass


def dom_xss_probe(url: str, *, in_scope: Callable[[str], bool],
                  params: list[str] | None = None,
                  headers: dict | None = None, timeout: float = 15.0) -> dict:
    """Execution-confirmed DOM/reflected XSS probe for one in-scope URL.

    Installs the sentinel, then navigates once per crafted injection (query
    params + fragment). A token that lands in ``window.__btx_hits`` proves the
    injected handler actually executed in the browser — the only machine-checkable
    proof for a DOM-based sink. Returns ``dom_xss.confirmed`` with the executed
    injection points, or an empty, honest negative. Never a false positive: no
    sentinel callback, no finding.
    """
    url = str(url or "").strip()
    if not url:
        raise RuntimeError("dom_xss_probe requires a 'url'")
    injections = build_injections(url, params)
    if sync_playwright is None:
        out = _unavailable(url)
        out["dom_xss"] = {"confirmed": False, "hits": [], "tested": len(injections)}
        return out

    fired: list[str] = []
    pw = browser = context = None
    tested = 0
    try:
        pw = sync_playwright().start()
        browser, context, page = _launch(pw, headers, in_scope, timeout)
        for inj in injections:
            test_url = inj["test_url"]
            if in_scope is not None and not in_scope(test_url):
                continue
            tested += 1
            if not _goto(page, test_url, timeout):
                continue
            try:
                page.wait_for_timeout(250)
            except Exception:
                pass
            try:
                hits = page.evaluate("window.__btx_hits || []") or []
                for h in hits:
                    if str(h) not in fired:
                        fired.append(str(h))
            except Exception:
                pass
        confirmed = decide_dom_xss(injections, fired)
        return {
            "available": True,
            "url": url,
            "dom_xss": {
                "confirmed": bool(confirmed),
                "hits": confirmed,
                "tested": tested,
                "injection_points": len(injections),
            },
            "note": ("" if confirmed else
                     "No injected payload executed in the browser: either not "
                     "vulnerable, or the value is encoded/sanitized before it reaches a sink."),
        }
    except Exception as exc:  # noqa: BLE001
        out = _unavailable(url, {"available": True,
                                 "error": f"{type(exc).__name__}: {exc}"[:300]})
        out["dom_xss"] = {"confirmed": False, "hits": [], "tested": tested}
        return out
    finally:
        for closer in (lambda: context and context.close(),
                       lambda: browser and browser.close(),
                       lambda: pw and pw.stop()):
            try:
                closer()
            except Exception:
                pass
