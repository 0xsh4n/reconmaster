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

# href/src/value attributes in any tag (quoted or bare).
_ATTR_RE = re.compile(
    r"""\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.I,
)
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


def _fetch_robots(seed: str, session, timeout: float, verify: bool) -> list[str]:
    """Return Disallow prefixes for ``User-agent: *`` from robots.txt."""
    parts = urlsplit(seed)
    root = urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))
    try:
        resp = session.get(root, timeout=timeout, verify=verify,
                           headers={"User-Agent": DEFAULT_UA})
        if resp.status_code != 200:
            return []
        text = resp.text[:200_000]
    except Exception:
        return []
    disallow, applies = [], False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if key == "user-agent":
            applies = val == "*"
        elif key == "disallow" and applies and val:
            disallow.append(val)
    return disallow


def _blocked_by_robots(url: str, disallow: list[str]) -> bool:
    path = urlsplit(url).path or "/"
    for prefix in disallow:
        if prefix == "/":
            return True
        if path.startswith(prefix.rstrip("*")):
            return True
    return False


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
    ):
        self.seeds = [clean_url(s) for s in (seeds or []) if clean_url(s)]
        self.scope = scope
        self.session = session
        self.max_pages = max(1, min(1000, int(max_pages)))
        self.max_depth = max(0, min(10, int(max_depth)))
        self.timeout = max(1.0, float(timeout))
        self.verify = bool(verify)
        self.delay = 1.0 / max(0.5, min(50.0, float(rate_limit)))
        self.respect_robots = bool(respect_robots)
        self.skip_stateful = bool(skip_stateful)
        self.cancel = cancel or (lambda: False)

        self.visited: set[str] = set()
        self.pages: list[dict] = []
        self.urls: list[str] = []
        self.js_files: set[str] = set()
        self.forms: list[dict] = []
        self.errors: list[dict] = []
        self.scope_dropped: list[dict] = []
        self.skipped: list[dict] = []
        self._robots: list[str] = []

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

    def crawl(self) -> dict:
        started = time.time()
        queue = deque((u, 0) for u in self.seeds)
        for u in self.seeds:
            self.visited.add(u)
        self.urls = list(self.seeds)
        if self.respect_robots and self.seeds:
            self._robots = _fetch_robots(self.seeds[0], self.session or requests.Session(),
                                         self.timeout, self.verify)
        fetched = 0
        while queue and fetched < self.max_pages and not self.cancel():
            url, depth = queue.popleft()
            if not self._allowed(url):
                continue
            if self.skip_stateful and _looks_stateful(url):
                self.skipped.append({"url": url, "reason": "state-changing/logout route"})
                continue
            if self._robots and _blocked_by_robots(url, self._robots):
                self.skipped.append({"url": url, "reason": "disallowed by robots.txt"})
                continue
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
                self.urls.append(resp.url)

                if ctype.startswith("text/html") or ctype in ("application/xhtml+xml", ""):
                    tm = _TITLE_RE.search(body)
                    if tm:
                        page["title"] = html_mod.unescape(re.sub(r"\s+", " ", tm.group(1))).strip()[:200]
                    links = _extract_links(body, resp.url)
                    for link in links:
                        link = clean_url(link)
                        if not link:
                            continue
                        # JavaScript bundles are the richest source of API
                        # routes on a SPA. Record them before the generic asset
                        # filter (which intentionally skips images/fonts) and
                        # do not waste a crawl request re-fetching them as HTML.
                        if link.lower().split("?")[0].endswith(".js"):
                            self.js_files.add(link)
                            if link not in self.urls:
                                self.urls.append(link)
                            continue
                        if _is_asset(link):
                            if link not in self.urls:
                                self.urls.append(link)
                            continue
                        if link not in self.urls:
                            self.urls.append(link)
                        if link in self.visited:
                            continue
                        if depth + 1 > self.max_depth:
                            continue
                        if not self._allowed(link):
                            continue
                        self.visited.add(link)
                        queue.append((link, depth + 1))
                    page["links"] = len(links)
                    for form in _extract_forms(body, resp.url):
                        self.forms.append(form)
                    page["forms"] = len([f for f in self.forms if f["source"] == resp.url])
                    for path in _extract_js_paths(body, resp.url):
                        path = clean_url(path)
                        if not path:
                            continue
                        if path.lower().split("?")[0].endswith(".js"):
                            self.js_files.add(path)
                        if path not in self.urls:
                            self.urls.append(path)
                            if depth + 1 <= self.max_depth and path not in self.visited and self._allowed(path):
                                if not (self.skip_stateful and _looks_stateful(path)):
                                    self.visited.add(path)
                                    queue.append((path, depth + 1))
                elif ctype in ("application/json", "application/javascript"):
                    if "javascript" in ctype:
                        self.js_files.add(resp.url)
                    for path in _extract_js_paths(body, resp.url):
                        path = clean_url(path)
                        if path and path not in self.urls:
                            self.urls.append(path)
                            if path.lower().split("?")[0].endswith(".js"):
                                self.js_files.add(path)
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
        params = sorted({p for u in urls for p in parse_qs(urlsplit(u).query, keep_blank_values=True)})
        total = len(urls)
        return {
            "seeds": self.seeds,
            "total": total,
            "pages_crawled": len(self.pages),
            "urls": urls,
            "pages": self.pages,
            "js_files": sorted(self.js_files),
            "forms": self.forms,
            "paths": paths,
            "param_names": params,
            "param_urls": sum(1 for u in urls if urlsplit(u).query),
            "scope_dropped": self.scope_dropped[:200],
            "scope_dropped_count": len(self.scope_dropped),
            "skipped": self.skipped[:200],
            "skipped_count": len(self.skipped),
            "errors": self.errors[:200],
            "error_count": len(self.errors),
            "robots": self._robots,
            "stats": {
                "queued": total,
                "fetched": len(self.pages),
                "errors": len(self.errors),
                "scope_dropped": len(self.scope_dropped),
                "skipped": len(self.skipped),
                "javascript_files": len(self.js_files),
                "forms": len(self.forms),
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
    )
    return spider.crawl()
