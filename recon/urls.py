"""URL intelligence — gather historical URLs, probe which are alive, and sort
them into vuln-testing buckets. Pure Python, no external tools required.

Pipeline: Wayback Machine (CDX) + OTX  ->  de-dupe  ->  concurrent alive probe
->  categorise by likely bug class (SQLi / XSS / open-redirect / SSRF / LFI /
SSTI / prototype-pollution / IDOR) using gf-style parameter heuristics, plus
admin/login pages, JS files and interesting extensions.

When the Docker ProjectDiscovery tools are available (katana, gau), the engine
can feed their output through :func:`categorize` as well — same buckets.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import ipaddress
import threading
import time
from urllib.parse import parse_qs, urlparse

import requests

from .utils import DEFAULT_UA, dedupe

# gf-style parameter name sets (the classic one-liner-JS patterns, trimmed).
PARAM_BUCKETS = {
    "sqli": {"id", "select", "report", "role", "update", "query", "user", "name",
             "sort", "where", "search", "params", "process", "row", "view",
             "table", "from", "sel", "results", "order", "keyword", "column",
             "field", "delete", "string", "number", "filter", "cat", "pid"},
    "xss": {"q", "s", "search", "query", "keyword", "id", "page", "name", "key",
            "p", "title", "data", "callback", "redirect", "return", "url",
            "view", "message", "comment", "text", "email"},
    "redirect": {"url", "redirect", "redirect_uri", "redirect_url", "next",
                 "redir", "return", "returnurl", "return_url", "goto", "dest",
                 "destination", "continue", "r", "u", "out", "to", "target",
                 "go", "link", "forward", "image_url"},
    "ssrf": {"url", "uri", "dest", "redirect", "path", "continue", "data",
             "reference", "site", "html", "domain", "callback", "feed", "host",
             "port", "to", "out", "dir", "show", "navigation", "open", "proxy",
             "fetch", "resource", "load"},
    "lfi": {"file", "document", "folder", "root", "path", "pg", "style", "pdf",
            "template", "doc", "page", "name", "cat", "dir", "action", "board",
            "download", "prefix", "include", "inc", "locate", "show", "content",
            "layout", "mod", "conf", "view"},
    "ssti": {"template", "preview", "render", "view", "page", "id", "name",
             "message", "q", "search", "keyword", "query"},
    "proto": {"__proto__", "constructor", "prototype", "proto"},
    "idor": {"id", "user", "user_id", "userid", "account", "account_id", "number",
             "order", "order_id", "no", "doc", "docid", "key", "email", "group",
             "profile", "uid", "customer", "invoice", "report_id"},
}

ADMIN_HINTS = ("admin", "login", "signin", "sign-in", "logon", "dashboard",
               "cpanel", "wp-admin", "wp-login", "portal", "auth", "console",
               "manage", "administrator", "controlpanel", "backend", "sysadmin")

INTERESTING_EXT = (".json", ".xml", ".config", ".conf", ".ini", ".env", ".bak",
                   ".old", ".sql", ".zip", ".tar", ".gz", ".log", ".yml", ".yaml",
                   ".txt", ".pem", ".key", ".db")


# --------------------------------------------------------------------------- #
# Gather
# --------------------------------------------------------------------------- #
def wayback_urls(domain: str, cap: int = 5000, timeout: float = 30.0, session=None) -> list[str]:
    """Historical URLs for *.domain from the Wayback Machine CDX API."""
    http = session or requests
    url = "https://web.archive.org/cdx/search/cdx"
    out = []
    try:
        resp = http.get(
            url,
            params={"url": f"*.{domain}/*", "output": "json", "fl": "original",
                    "collapse": "urlkey", "limit": cap},
            timeout=timeout,
            headers={"User-Agent": DEFAULT_UA},
        )
        if resp.status_code == 200 and resp.text.strip():
            rows = resp.json()
            out = [r[0] for r in rows[1:]] if rows and isinstance(rows[0], list) else []
    except Exception:
        pass
    return out


def otx_urls(domain: str, cap: int = 2000, timeout: float = 20.0, session=None) -> list[str]:
    """URLs AlienVault OTX has observed for the domain (paged, no key)."""
    http = session or requests
    out = []
    try:
        for page in range(1, 4):
            api = (f"https://otx.alienvault.com/api/v1/indicators/domain/"
                   f"{domain}/url_list?limit=500&page={page}")
            resp = http.get(api, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
            if resp.status_code != 200:
                break
            data = resp.json()
            for row in data.get("url_list", []):
                if row.get("url"):
                    out.append(row["url"])
            if not data.get("has_next") or len(out) >= cap:
                break
    except Exception:
        pass
    return out[:cap]


def gather(domain: str, cap: int = 6000, timeout: float = 30.0, session=None,
           historical_urls: list[str] | None = None,
           historical_source: str = "gau",
           crawl_urls: list[str] | None = None,
           scope=None) -> dict:
    # Prefer gau when the toolbox is available; retain direct CDX as a fallback
    # so URL intel still works without Docker. Private/loopback targets have no
    # public archive history, so skip those external lookups entirely (they only
    # add latency on isolated or air-gapped hosts).
    host_only = (urlparse(domain if "://" in domain else "//" + domain).hostname or "").lower().rstrip(".")
    local_target = False
    try:
        addr = ipaddress.ip_address(host_only)
        local_target = (addr.is_private or addr.is_loopback or addr.is_link_local
                        or addr.is_reserved or addr.is_multicast or addr.is_unspecified)
    except ValueError:
        local_target = host_only in ("localhost",) or host_only.endswith(".localhost")
    if local_target:
        wb = historical_urls[:cap] if historical_urls else []
        otx = []
    else:
        wb = historical_urls[:cap] if historical_urls else wayback_urls(
            domain, cap=cap, timeout=timeout, session=session)
        otx = otx_urls(domain, cap=min(cap, 2000), timeout=timeout, session=session)
    katana = crawl_urls or []
    expected_host = host_only

    def in_domain(url: str) -> bool:
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            return bool(host and expected_host and
                        (host == expected_host or host.endswith("." + expected_host)))
        except (TypeError, ValueError):
            return False

    # Historical feeds and crawlers can include third-party links. Keep them
    # out of active probes and downstream endpoint testing.
    candidates = [u for u in (wb + otx + katana)
                  if isinstance(u, str) and u.lower().startswith(("http://", "https://"))
                  and in_domain(u)]
    if scope is not None:
        candidates = [u for u in candidates if scope.is_in_scope(u)[0]]
    allu = dedupe(candidates)
    source_key = historical_source if historical_urls else "wayback"
    return {"urls": allu[:cap], "sources": {
        source_key: len(wb), "otx": len(otx), "katana": len(katana)}}


# --------------------------------------------------------------------------- #
# Alive probe (httpx-lite)
# --------------------------------------------------------------------------- #
def probe_alive(urls: list[str], workers: int = 40, timeout: float = 6.0,
                cap: int = 400, verify: bool = False, session=None,
                rate_limit: float = 2.0) -> list[dict]:
    """Probe URLs at a controlled request rate; mark targets that return 429."""
    sample = urls[:cap]
    alive = []
    rate_limit = max(0.1, float(rate_limit))
    interval = 1.0 / rate_limit
    next_slot = 0.0
    slot_lock = threading.Lock()

    def wait_for_slot():
        nonlocal next_slot
        with slot_lock:
            now = time.monotonic()
            slot = max(now, next_slot)
            next_slot = slot + interval
        delay = slot - now
        if delay > 0:
            time.sleep(delay)

    def one(u):
        http = session or requests
        for attempt in range(2):
            try:
                wait_for_slot()
                # Count a redirect as alive without automatically requesting
                # every hop outside the shared request-rate limiter.
                r = http.get(u, timeout=timeout, allow_redirects=False, verify=verify,
                             headers={"User-Agent": DEFAULT_UA}, stream=True)
                ctype = r.headers.get("Content-Type", "").split(";")[0]
                clen = r.headers.get("Content-Length")
                status = r.status_code
                retry_after = r.headers.get("Retry-After")
                r.close()
                if status == 429 and attempt == 0:
                    try:
                        if retry_after:
                            try:
                                delay = float(retry_after)
                            except ValueError:
                                retry_at = parsedate_to_datetime(retry_after)
                                if retry_at.tzinfo is None:
                                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                                delay = (retry_at - datetime.now(timezone.utc)).total_seconds()
                            delay = max(0.0, delay)
                        else:
                            delay = 1.0
                    except (TypeError, ValueError, OverflowError):
                        delay = 1.0
                    if delay <= 30.0:
                        time.sleep(delay)
                        continue
                if status < 500:
                    return {"url": u, "status": status, "content_type": ctype,
                            "length": clen, "rate_limited": status == 429}
            except Exception:
                return None
        return None

    # Limit both start rate and in-flight work so slow hosts cannot accumulate
    # dozens of outstanding requests behind the rate limiter.
    workers = max(1, min(int(workers), max(1, int(rate_limit * 2))))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(one, u) for u in sample]
        for f in as_completed(futures):
            res = f.result()
            if res:
                alive.append(res)
    return sorted(alive, key=lambda x: x["url"])


# --------------------------------------------------------------------------- #
# Categorise
# --------------------------------------------------------------------------- #
def categorize(urls: list[str], per_bucket: int = 150) -> dict:
    """Bucket URLs by likely bug class (param heuristics) + admin/JS/ext views."""
    buckets = {k: [] for k in PARAM_BUCKETS}
    admin, js, by_ext = [], [], {}
    seen_params = {k: set() for k in PARAM_BUCKETS}

    for u in urls:
        try:
            p = urlparse(u)
        except Exception:
            continue
        path_low = (p.path or "").lower()
        qs = parse_qs(p.query or "")
        names = {n.lower() for n in qs}

        if qs:
            for bucket, keys in PARAM_BUCKETS.items():
                hit = names & keys
                if hit:
                    sig = (p.scheme + p.netloc + p.path, frozenset(names))
                    if sig not in seen_params[bucket] and len(buckets[bucket]) < per_bucket:
                        seen_params[bucket].add(sig)
                        buckets[bucket].append({"url": u, "params": sorted(hit)})

        if any(h in path_low for h in ADMIN_HINTS) and len(admin) < per_bucket:
            admin.append(u)
        if path_low.endswith(".js") and len(js) < per_bucket:
            js.append(u)
        for ext in INTERESTING_EXT:
            if path_low.endswith(ext):
                by_ext.setdefault(ext, [])
                if len(by_ext[ext]) < 60:
                    by_ext[ext].append(u)

    return {
        "categories": {k: v for k, v in buckets.items() if v},
        "category_counts": {k: len(v) for k, v in buckets.items() if v},
        "admin_login": dedupe(admin),
        "js_files": dedupe(js),
        "by_extension": by_ext,
        "param_urls_total": sum(len(v) for v in buckets.values()),
    }


def run(domain: str, do_probe: bool = True, cap: int = 6000, session=None,
        verify: bool = False, rate_limit: float = 2.0,
        historical_urls: list[str] | None = None,
        historical_source: str = "gau",
        crawl_urls: list[str] | None = None,
        scope=None) -> dict:
    """Full URL-intel pass used by the engine."""
    g = gather(domain, cap=cap, session=session, historical_urls=historical_urls,
               historical_source=historical_source, crawl_urls=crawl_urls,
               scope=scope)
    cats = categorize(g["urls"])
    out = {"total": len(g["urls"]), "urls": g["urls"],
           "sources": g["sources"], **cats}
    if do_probe and g["urls"]:
        # Prioritise parameterised + admin URLs for the alive probe.
        priority = []
        for b in cats["categories"].values():
            priority.extend(x["url"] for x in b)
        priority.extend(cats["admin_login"])
        priority = dedupe(priority) or g["urls"]
        out["alive"] = probe_alive(priority, session=session, verify=verify,
                                    rate_limit=rate_limit)
        out["rate_limited_count"] = sum(1 for row in out["alive"] if row.get("rate_limited"))
        out["alive_count"] = len(out["alive"]) - out["rate_limited_count"]
    return out
