"""In-process web spider for path and endpoint discovery.

The Docker toolbox already ships ``katana``, but it is optional and unavailable
on hosts without Docker. This crawler is the always-available equivalent: a
polite, scope-aware breadth-first walk that turns a seed URL into a map of
reachable paths, forms, query parameters, JavaScript files and API endpoints.

Design notes:

  * **Scope first.** Every URL is checked by a :class:`~recon.scope_filter.ScopeFilter`
    (or any object exposing ``is_in_scope(value) -> (bool, reason)``). Anything
    outside the authorized targets is dropped and reported, never fetched.
  * **GET only.** Forms are recorded, not submitted; state-changing and
    logout-style routes are skipped by default.
  * **Bounded.** Depth, page count, response size and request rate are all
    capped, and a cancel callback is honoured between requests.
  * **Traffic-aware.** Pass the scan's ``requests.Session`` (the one carrying
    the :class:`~recon.traffic.TrafficRecorder` response hook) and every crawl
    request lands in the HTTP history automatically.

The output is intentionally shaped like the existing ``url_intel`` module so
the engine can feed crawled URLs straight into its vulnerability buckets.
"""

from __future__ import annotations

import html as html_mod
import re
import time
from collections import deque
from datetime import datetime
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

from .utils import DEFAULT_UA

try:  # requests is a hard dependency, but keep import failures graceful.
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore


MAX_BODY = 2 * 1024 * 1024  # never buffer more than 2 MB of a page

_SKIP_SCHEMES = ("mailto:", "javascript:", "tel:", "data:", "blob:", "sms:", "file:")
_SKIP_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".avi", ".mov", ".wav",
    ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".pdf", ".doc", ".docx", ".xls",
    ".xlsx", ".ppt", ".pptx", ".css",
)
_STATEFUL = ("logout", "log-out", "signout", "sign-out", "delete", "remove",
             "destroy", "unsubscribe", "cancel", "revoke")

# href/src/value attributes in any tag (quoted or bare), plus the data-* and
# form/media URL attributes SPAs and frameworks lean on.
_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|poster|data-url|data-href|data-src|data-link|ping)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.I,
)
# srcset carries a comma-separated list of "URL descriptor" pairs.
_SRCSET_RE = re.compile(r"""\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\s*>", re.I | re.S)
_FORM_ATTR_RE = re.compile(
    r"""\b(action|method)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.I
)
_INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I | re.S)
_NAME_RE = re.compile(r"""\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?[^"'>]*url=([^"'>\s]+)""",
    re.I,
)
# Paths and endpoints embedded in inline JavaScript strings.
_JS_PATH_RE = re.compile(
    r"""["'`]((?:https?://[^"'`\s<>]+)|(?:/(?!\*)[^"'`\s<>]{2,200}))["'`]"""
)


def _now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


def clean_url(url: str) -> str:
    """Normalise a URL: drop the fragment, keep scheme/host/path/query as-is."""
    raw = html_mod.unescape((url or "").strip())
    if not raw:
        return ""
    parts = urlsplit(raw)
    if parts.scheme and parts.scheme.lower() not in ("http", "https"):
        return ""
    path = parts.path or "/"
    # Collapse duplicate slashes without touching the query.
    path = re.sub(r"/{2,}", "/", path)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


def _is_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in _SKIP_EXT)


def _looks_stateful(url: str) -> bool:
    low = (url or "").lower()
    path = urlsplit(low).path
    return any(tok in path for tok in _STATEFUL)


def _extract_links(body: str, base: str) -> list[str]:
    found: list[str] = []
    for m in _ATTR_RE.finditer(body):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        raw = raw.strip()
        if not raw or raw.startswith("#") or raw.lower().startswith(_SKIP_SCHEMES):
            continue
        found.append(urljoin(base, html_mod.unescape(raw)))
    for m in _META_REFRESH_RE.finditer(body):
        found.append(urljoin(base, html_mod.unescape((m.group(1) or "").strip())))
    for m in _SRCSET_RE.finditer(body):
        raw = (m.group(1) or m.group(2) or "")
        for cand in raw.split(","):
            u = cand.strip().split()[0] if cand.strip() else ""
            if u and not u.startswith("#") and not u.lower().startswith(_SKIP_SCHEMES):
                found.append(urljoin(base, html_mod.unescape(u)))
    return found


def _extract_js_paths(body: str, base: str) -> list[str]:
    """Pull endpoint-like strings out of inline JavaScript / JSON."""
    out: list[str] = []
    for m in _JS_PATH_RE.finditer(body):
        candidate = (m.group(1) or "").strip()
        if not candidate or candidate.startswith("//"):
            continue
        if candidate.startswith("http"):
            out.append(candidate)
        elif candidate.startswith("/") and not candidate.startswith("/*"):
            out.append(urljoin(base, candidate))
    return out


def _extract_forms(body: str, base: str) -> list[dict]:
    forms: list[dict] = []
    for m in _FORM_RE.finditer(body):
        attrs, inner = m.group(1) or "", m.group(2) or ""
        action, method = base, "GET"
        for a in _FORM_ATTR_RE.finditer(attrs):
            key = (a.group(1) or "").lower()
            val = html_mod.unescape(a.group(2) or a.group(3) or a.group(4) or "").strip()
            if key == "action" and val:
                action = urljoin(base, val)
            elif key == "method" and val:
                method = val.upper()
        params = []
        for inp in _INPUT_RE.finditer(inner):
            nm = _NAME_RE.search(inp.group(1) or "")
            if nm:
                name = html_mod.unescape(nm.group(1) or nm.group(2) or nm.group(3) or "").strip()
                if name and name not in params:
                    params.append(name)
        forms.append({"action": clean_url(action), "method": method,
                      "params": params, "source": base})
    return forms


def parse_robots(text: str) -> dict:
    """Parse robots.txt: Disallow prefixes for ``User-agent: *`` and Sitemap URLs.

    (Disallow is advisory discovery context here; a disallowed path is often the
    *most* interesting one, so the caller may choose to probe rather than skip.)"""
    disallow: list[str] = []
    sitemaps: list[str] = []
    applies = False
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if key == "user-agent":
            applies = val == "*"
        elif key == "disallow" and applies and val:
            disallow.append(val)
        elif key == "sitemap" and val:
            sitemaps.append(val)
    return {"disallow": disallow, "sitemaps": sitemaps}


def _fetch_robots(seed: str, session, timeout: float, verify: bool) -> dict:
    """Fetch and parse robots.txt. Returns {'disallow', 'sitemaps'}."""
    parts = urlsplit(seed)
    root = urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))
    try:
        resp = session.get(root, timeout=timeout, verify=verify,
                           headers={"User-Agent": DEFAULT_UA})
        if resp.status_code != 200:
            return {"disallow": [], "sitemaps": []}
        return parse_robots(resp.text[:200_000])
    except Exception:
        return {"disallow": [], "sitemaps": []}


def _blocked_by_robots(url: str, disallow: list[str]) -> bool:
    path = urlsplit(url).path or "/"
    for prefix in disallow:
        if prefix == "/":
            return True
        if path.startswith(prefix.rstrip("*")):
            return True
    return False


# --------------------------------------------------------------------------- #
# Master-spider discovery helpers (pure, offline-testable).                     #
# --------------------------------------------------------------------------- #
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
# A path segment that is an id/uuid/hash/date — collapsed so the crawler walks a
# template once instead of looping over thousands of near-identical URLs.
_ID_SEG_RE = re.compile(r"^(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{16,}|\d{4}-\d{2}-\d{2})$")

# Small, high-signal probe list ("scan for everything" discovery): config/API
# surface, framework consoles and accidentally-exposed VCS/secrets. GET-only.
COMMON_PATHS = (
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json",
    "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api", "/api/v1", "/api/v2",
    "/graphql", "/graphiql", "/.well-known/openid-configuration",
    "/actuator", "/actuator/health", "/actuator/env", "/metrics", "/server-status",
    "/.git/HEAD", "/.env", "/.env.local", "/config.json", "/status", "/health",
    "/admin", "/login", "/debug", "/phpinfo.php",
)
# Substrings that make a successful (or auth-gated) probe hit notable.
_INTERESTING = {
    "/.git/": "exposed VCS metadata (source-code disclosure)",
    "/.env": "exposed environment/secrets file",
    "swagger": "API schema exposed (full endpoint map)",
    "openapi": "API schema exposed (full endpoint map)",
    "api-docs": "API schema exposed (full endpoint map)",
    "/graphql": "GraphQL endpoint (introspection target)",
    "/actuator": "Spring Boot actuator exposed",
    "/metrics": "metrics endpoint exposed",
    "/phpinfo": "phpinfo() exposed",
    "/.well-known/openid": "OpenID configuration exposed",
}


def path_template(url: str) -> str:
    """Collapse id-like path segments + sorted query keys into a crawl-trap key.

    ``/user/42/orders/9f3a?ref=x`` and ``/user/99/orders/2b1c?ref=y`` map to the
    same template, so the crawler fetches a few representatives, not thousands.
    """
    parts = urlsplit(url)
    segs = [("{id}" if _ID_SEG_RE.match(s or "") else s) for s in (parts.path or "/").split("/")]
    keys = "&".join(sorted(parse_qs(parts.query, keep_blank_values=True).keys()))
    return parts.netloc.lower() + "/".join(segs) + ("?" + keys if keys else "")


def parse_sitemap(xml: str) -> list[str]:
    """Return every ``<loc>`` URL from a sitemap or sitemap index (regex, no XML
    parser — avoids entity-expansion attacks on untrusted content)."""
    out, seen = [], set()
    for loc in _LOC_RE.findall(xml or ""):
        u = clean_url(html_mod.unescape(loc))
        if u and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def extract_json_urls(text: str, base: str = "") -> list[str]:
    """Pull absolute URLs and root-relative paths out of a JSON document
    (API index responses, config blobs) by walking it recursively."""
    import json as _json
    try:
        data = _json.loads(text)
    except Exception:
        return []
    out, seen, stack, budget = [], set(), [data], 20000
    while stack and budget > 0:
        budget -= 1
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            s = cur.strip()
            u = ""
            if s.startswith("http://") or s.startswith("https://"):
                u = clean_url(s)
            elif s.startswith("/") and 1 < len(s) < 300 and " " not in s and "\n" not in s:
                u = clean_url(urljoin(base, s))
            if u and u not in seen:
                seen.add(u)
                out.append(u)
    return out


def parse_openapi(doc, base: str = "") -> list[dict]:
    """Turn an OpenAPI / Swagger document into endpoint records
    ``[{url, methods, params, source}]``. The richest API-surface source there is."""
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return []
    server = ""
    srv = doc.get("servers")
    if isinstance(srv, list) and srv and isinstance(srv[0], dict):
        server = str(srv[0].get("url") or "")
    elif doc.get("basePath"):
        server = str(doc.get("basePath"))
    http_methods = ("get", "post", "put", "patch", "delete", "head", "options")
    out: list[dict] = []
    for p, item in doc["paths"].items():
        if not isinstance(p, str):
            continue
        joined = (server.rstrip("/") + "/" + p.lstrip("/")) if server else p
        full = clean_url(urljoin(base, joined)) or urljoin(base, joined)
        methods, params = [], []
        if isinstance(item, dict):
            for mname, mval in item.items():
                if mname.lower() in http_methods:
                    methods.append(mname.upper())
                if isinstance(mval, dict):
                    for pr in (mval.get("parameters") or []):
                        if isinstance(pr, dict) and pr.get("name"):
                            params.append(str(pr["name"]))
        out.append({"url": full, "methods": methods or ["GET"],
                    "params": sorted(set(params)), "source": "openapi"})
    return out


def _looks_like_openapi(text: str):
    """If ``text`` is an OpenAPI/Swagger JSON doc, return it parsed, else None."""
    import json as _json
    try:
        doc = _json.loads(text)
    except Exception:
        return None
    if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) and (
            doc.get("openapi") or doc.get("swagger") or doc.get("info")):
        return doc
    return None


class Spider:
    """Breadth-first, scope-aware crawler."""

    def __init__(
        self,
        seeds: list[str],
        *,
        scope=None,
        session=None,
        max_pages: int = 80,
        max_depth: int = 3,
        timeout: float = 6.0,
        verify: bool = False,
        rate_limit: float = 4.0,
        respect_robots: bool = True,
        skip_stateful: bool = True,
        cancel=None,
        discover_sitemap: bool = True,
        probe_common: bool = False,
        parse_api_docs: bool = True,
        max_per_template: int = 3,
        extra_paths: list[str] | None = None,
    ):
        self.seeds = [clean_url(s) for s in (seeds or []) if clean_url(s)]
        self.scope = scope
        self.session = session
        self.max_pages = max(1, min(2000, int(max_pages)))
        self.max_depth = max(0, min(12, int(max_depth)))
        self.timeout = max(1.0, float(timeout))
        self.verify = bool(verify)
        self.delay = 1.0 / max(0.5, min(50.0, float(rate_limit)))
        self.respect_robots = bool(respect_robots)
        self.skip_stateful = bool(skip_stateful)
        self.cancel = cancel or (lambda: False)
        # Master-spider discovery switches.
        self.discover_sitemap = bool(discover_sitemap)
        self.probe_common = bool(probe_common)
        self.parse_api_docs = bool(parse_api_docs)
        self.max_per_template = max(1, min(50, int(max_per_template)))
        self.extra_paths = [p for p in (extra_paths or []) if isinstance(p, str) and p.strip()]

        self.visited: set[str] = set()
        self.pages: list[dict] = []
        self.urls: list[str] = []
        self._url_seen: set[str] = set()
        self.js_files: set[str] = set()
        self.forms: list[dict] = []
        self.api_endpoints: list[dict] = []
        self.interesting: list[dict] = []
        self.sitemaps: list[str] = []
        self.errors: list[dict] = []
        self.scope_dropped: list[dict] = []
        self.skipped: list[dict] = []
        self._robots: dict = {"disallow": [], "sitemaps": []}
        self._template_counts: dict[str, int] = {}
        self.queue: deque = deque()

    # ------------------------------------------------------------------ scope
    def _allowed(self, url: str) -> bool:
        if self.scope is None:
            return True
        checker = getattr(self.scope, "is_in_scope", None)
        if checker is None:
            checker = getattr(self.scope, "is_host_in_scope", None)
        if checker is None:
            return True
        try:
            ok, reason = checker(url)
        except Exception:
            return False
        if not ok:
            self.scope_dropped.append({"url": url, "reason": reason})
        return bool(ok)

    # ------------------------------------------------------------------- fetch
    def _get(self, url: str):
        sess = self.session
        if sess is None:
            sess = requests.Session()
            sess.headers.update({"User-Agent": DEFAULT_UA})
            sess.verify = self.verify
        return sess.get(url, timeout=self.timeout, verify=self.verify,
                        allow_redirects=True, stream=True,
                        headers={"User-Agent": DEFAULT_UA})

    # ---------------------------------------------------------------- discovery
    def _record_url(self, url: str) -> str:
        """Note a discovered URL (deduped, order-preserving); return it or ''."""
        u = clean_url(url)
        if not u:
            return ""
        if u not in self._url_seen:
            self._url_seen.add(u)
            self.urls.append(u)
        return u

    def _note_interesting(self, url: str, status: int) -> None:
        low = (url or "").lower()
        for marker, why in _INTERESTING.items():
            if marker in low:
                self.interesting.append({"url": url, "status": status, "why": why})
                return

    def _consider(self, url: str, depth: int) -> None:
        """Record a link and enqueue it for crawling when it clears every gate
        (scope, stateful, robots, depth, and the per-template crawl-trap cap)."""
        u = self._record_url(url)
        if not u:
            return
        if u.lower().split("?")[0].endswith(".js"):
            self.js_files.add(u)          # mined by jsanalyzer, not crawled as a page
            return
        if _is_asset(u) or u in self.visited or depth > self.max_depth:
            return
        if not self._allowed(u):
            return
        if self.skip_stateful and _looks_stateful(u):
            self.skipped.append({"url": u, "reason": "state-changing/logout route"})
            return
        if self._robots.get("disallow") and _blocked_by_robots(u, self._robots["disallow"]):
            self.skipped.append({"url": u, "reason": "disallowed by robots.txt"})
            return
        tmpl = path_template(u)
        if self._template_counts.get(tmpl, 0) >= self.max_per_template:
            return                        # enough representatives of this template
        self._template_counts[tmpl] = self._template_counts.get(tmpl, 0) + 1
        self.visited.add(u)
        self.queue.append((u, depth))

    def _seed_from_sitemaps(self) -> None:
        """Fetch sitemap(s) from robots + /sitemap.xml (and nested indexes) and
        seed their URLs — the fastest way to a full path map when published."""
        sess = self.session or requests.Session()
        candidates = list(self._robots.get("sitemaps") or [])
        parts = urlsplit(self.seeds[0])
        candidates.append(urlunsplit((parts.scheme, parts.netloc, "/sitemap.xml", "", "")))
        seen_map, fetched_maps, i = set(), 0, 0
        while i < len(candidates) and fetched_maps < 10 and not self.cancel():
            sm = clean_url(candidates[i]); i += 1
            if not sm or sm in seen_map or not self._allowed(sm):
                continue
            seen_map.add(sm)
            try:
                r = sess.get(sm, timeout=self.timeout, verify=self.verify,
                             headers={"User-Agent": DEFAULT_UA})
                if r.status_code != 200:
                    continue
                locs = parse_sitemap(r.text[:2_000_000])
            except Exception:
                continue
            fetched_maps += 1
            self.sitemaps.append(sm)
            for loc in locs:
                if loc.lower().split("?")[0].endswith(".xml") and loc not in seen_map:
                    candidates.append(loc)      # nested sitemap index
                else:
                    self._consider(loc, 1)

    def _probe_common(self) -> None:
        """GET a small, high-signal path list on each seed origin (opt-in). Finds
        the config/API/VCS surface a link crawl never reaches."""
        sess = self.session or requests.Session()
        origins: list[str] = []
        for seed in self.seeds:
            p = urlsplit(seed)
            origin = urlunsplit((p.scheme, p.netloc, "", "", ""))
            if origin not in origins:
                origins.append(origin)
        paths = list(COMMON_PATHS) + list(self.extra_paths)
        for origin in origins[:2]:
            for path in paths:
                if self.cancel():
                    return
                url = clean_url(urljoin(origin + "/", path.lstrip("/")))
                if not url or not self._allowed(url):
                    continue
                try:
                    r = sess.get(url, timeout=self.timeout, verify=self.verify,
                                 allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
                except Exception:
                    continue
                if r.status_code < 400 or r.status_code in (401, 403):
                    self._record_url(r.url)
                    self._note_interesting(url, r.status_code)
                    if r.status_code < 400:
                        self._consider(r.url, 1)
                if self.delay:
                    time.sleep(self.delay)

    def crawl(self) -> dict:
        started = time.time()
        self.queue = deque()
        for u in self.seeds:
            self.visited.add(u)
            self._record_url(u)
            self.queue.append((u, 0))
        if self.respect_robots and self.seeds:
            self._robots = _fetch_robots(self.seeds[0], self.session or requests.Session(),
                                         self.timeout, self.verify)
        if self.discover_sitemap and self.seeds and not self.cancel():
            self._seed_from_sitemaps()
        if self.probe_common and self.seeds and not self.cancel():
            self._probe_common()

        fetched = 0
        while self.queue and fetched < self.max_pages and not self.cancel():
            url, depth = self.queue.popleft()
            resp = None
            try:
                resp = self._get(url)
                status = resp.status_code
                ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                body = ""
                if ctype.startswith("text/") or ctype in ("application/xhtml+xml",
                                                          "application/json",
                                                          "application/javascript"):
                    chunks, total = [], 0
                    for chunk in resp.iter_content(65536):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > MAX_BODY:
                            break
                        chunks.append(chunk)
                    body = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
                page = {
                    "url": url,
                    "final_url": resp.url,
                    "status": status,
                    "content_type": ctype,
                    "depth": depth,
                    "bytes": len(body),
                    "title": "",
                    "links": 0,
                    "forms": 0,
                }
                self._record_url(resp.url)
                self._note_interesting(resp.url, status)

                if ctype.startswith("text/html") or ctype in ("application/xhtml+xml", ""):
                    tm = _TITLE_RE.search(body)
                    if tm:
                        page["title"] = html_mod.unescape(re.sub(r"\s+", " ", tm.group(1))).strip()[:200]
                    links = _extract_links(body, resp.url)
                    for link in links:
                        self._consider(link, depth + 1)
                    page["links"] = len(links)
                    for form in _extract_forms(body, resp.url):
                        self.forms.append(form)
                    page["forms"] = len([f for f in self.forms if f["source"] == resp.url])
                    for path in _extract_js_paths(body, resp.url):
                        self._consider(path, depth + 1)
                elif ctype in ("application/json", "application/javascript"):
                    if "javascript" in ctype:
                        self.js_files.add(resp.url)
                    else:
                        # JSON — mine embedded URLs and ingest OpenAPI/Swagger.
                        for u in extract_json_urls(body, resp.url):
                            self._consider(u, depth + 1)
                        if self.parse_api_docs:
                            doc = _looks_like_openapi(body)
                            if doc:
                                for ep in parse_openapi(doc, resp.url):
                                    self.api_endpoints.append(ep)
                                    self._record_url(ep["url"])
                                    if "GET" in ep["methods"]:
                                        self._consider(ep["url"], depth + 1)
                    for path in _extract_js_paths(body, resp.url):
                        self._consider(path, depth + 1)
                self.pages.append(page)
                fetched += 1
            except Exception as exc:  # noqa: BLE001 - a dead link must not stop the crawl
                self.errors.append({"url": url, "time": _now_hms(),
                                    "error": f"{type(exc).__name__}: {exc}"[:220]})
            finally:
                try:
                    if resp is not None:
                        resp.close()
                except Exception:
                    pass
            if self.delay:
                time.sleep(self.delay)

        # De-duplicate while preserving discovery order.
        seen = set()
        urls = []
        for u in self.urls:
            u = clean_url(u) or u
            if u and u not in seen:
                seen.add(u)
                urls.append(u)
        paths = sorted({urlsplit(u).path or "/" for u in urls})
        params = {p for u in urls for p in parse_qs(urlsplit(u).query, keep_blank_values=True)}
        for ep in self.api_endpoints:
            params.update(ep.get("params") or [])
        params = sorted(params)
        total = len(urls)
        return {
            "seeds": self.seeds,
            "total": total,
            "pages_crawled": len(self.pages),
            "urls": urls,
            "pages": self.pages,
            "js_files": sorted(self.js_files),
            "forms": self.forms,
            "api_endpoints": self.api_endpoints,
            "interesting": self.interesting,
            "sitemaps": self.sitemaps,
            "paths": paths,
            "param_names": params,
            "param_urls": sum(1 for u in urls if urlsplit(u).query),
            "scope_dropped": self.scope_dropped[:200],
            "scope_dropped_count": len(self.scope_dropped),
            "skipped": self.skipped[:200],
            "skipped_count": len(self.skipped),
            "errors": self.errors[:200],
            "error_count": len(self.errors),
            "robots": self._robots.get("disallow", []),
            "stats": {
                "queued": total,
                "fetched": len(self.pages),
                "errors": len(self.errors),
                "scope_dropped": len(self.scope_dropped),
                "skipped": len(self.skipped),
                "javascript_files": len(self.js_files),
                "forms": len(self.forms),
                "api_endpoints": len(self.api_endpoints),
                "interesting": len(self.interesting),
                "sitemaps": len(self.sitemaps),
            },
            "duration": round(time.time() - started, 1),
            "finished": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }


def run(
    seeds: list[str] | str,
    *,
    scope=None,
    session=None,
    max_pages: int = 80,
    max_depth: int = 3,
    timeout: float = 6.0,
    verify: bool = False,
    rate_limit: float = 4.0,
    respect_robots: bool = True,
    skip_stateful: bool = True,
    cancel=None,
    discover_sitemap: bool = True,
    probe_common: bool = False,
    parse_api_docs: bool = True,
    max_per_template: int = 3,
    extra_paths: list[str] | None = None,
) -> dict:
    """Crawl ``seeds`` and return a discovery report."""
    if requests is None:  # pragma: no cover
        return {"error": "requests is not installed", "urls": [], "stats": {}}
    seed_list = [seeds] if isinstance(seeds, str) else list(seeds or [])
    spider = Spider(
        seed_list, scope=scope, session=session, max_pages=max_pages,
        max_depth=max_depth, timeout=timeout, verify=verify,
        rate_limit=rate_limit, respect_robots=respect_robots,
        skip_stateful=skip_stateful, cancel=cancel,
        discover_sitemap=discover_sitemap, probe_common=probe_common,
        parse_api_docs=parse_api_docs, max_per_template=max_per_template,
        extra_paths=extra_paths,
    )
    return spider.crawl()
