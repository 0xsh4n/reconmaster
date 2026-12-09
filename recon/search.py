"""Internet search OSINT — actually *runs* recon searches (not just builds dork
links) via DuckDuckGo's HTML endpoint, which needs no API key, and brings the
result URLs back for analysis.

Best-effort: search engines rate-limit and occasionally serve challenges, so a
failed query just returns nothing rather than breaking the scan.
"""

from __future__ import annotations

import re
import time
from html import unescape
from urllib.parse import parse_qs, unquote, urlparse

import requests

from .utils import DEFAULT_UA, dedupe

DDG_HTML = "https://html.duckduckgo.com/html/"

# A compact set of high-signal recon queries, scoped to the target at run time.
RECON_QUERIES = [
    ('site:{d}', "Indexed pages"),
    ('site:{d} (inurl:admin OR inurl:login OR inurl:dashboard)', "Admin / login"),
    ('site:{d} (ext:env OR ext:log OR ext:sql OR ext:bak OR ext:conf)', "Exposed files"),
    ('site:{d} (intext:"api_key" OR intext:"password" OR intext:"secret")', "Possible secrets"),
    ('site:{d} (inurl:api OR inurl:/v1/ OR inurl:swagger)', "APIs / docs"),
    ('site:*.{d} -www', "Subdomains in the index"),
    ('site:github.com "{d}"', "Mentions on GitHub"),
    ('site:{d} (inurl:redirect OR inurl:url= OR inurl:"?id=")', "Testable params"),
]


def ddg_search(query: str, max_results: int = 10, timeout: float = 15.0,
               session=None) -> list[dict]:
    http = session or requests
    results = []
    try:
        resp = http.post(
            DDG_HTML,
            data={"q": query, "kl": "us-en"},
            headers={"User-Agent": DEFAULT_UA, "Referer": "https://duckduckgo.com/"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return results
        html = resp.text
        for m in re.finditer(r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', html, re.S):
            href, title = m.group(1), re.sub(r"<[^>]+>", "", m.group(2))
            url = _clean_ddg(href)
            if url:
                results.append({"url": url, "title": unescape(title).strip()[:160]})
            if len(results) >= max_results:
                break
    except Exception:
        return results
    return results


def _clean_ddg(href: str) -> str | None:
    if href.startswith("//"):
        href = "https:" + href
    try:
        p = urlparse(href)
        if "duckduckgo.com" in p.netloc and "uddg" in (p.query or ""):
            u = parse_qs(p.query).get("uddg", [None])[0]
            return unquote(u) if u else None
        if p.scheme in ("http", "https"):
            return href
    except Exception:
        return None
    return None


def run(domain: str, max_per_query: int = 8, pause: float = 0.8, session=None) -> dict:
    """Run the recon query set against DuckDuckGo and aggregate result URLs."""
    queries, all_urls = [], set()
    for tmpl, label in RECON_QUERIES:
        q = tmpl.format(d=domain)
        res = ddg_search(q, max_results=max_per_query, session=session)
        queries.append({"label": label, "query": q, "count": len(res), "results": res})
        all_urls.update(r["url"] for r in res)
        time.sleep(pause)  # be polite to avoid rate limiting
    return {
        "engine": "duckduckgo",
        "queries": queries,
        "urls": dedupe(sorted(all_urls)),
        "total_results": sum(q["count"] for q in queries),
    }
