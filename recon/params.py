"""Parameter inventory — aggregate discovered parameters per endpoint.

Checklist #54/#55. Pure analysis of data already collected (HTML forms from the
HTTP probe, query strings from URL intel, and JS-extracted endpoints) — it sends
no new requests of its own. Produces a per-endpoint parameter list and a flat set
of unique parameter names for wordlist/fuzzing use.
"""

from __future__ import annotations

from urllib.parse import urlparse, parse_qs


def _query_params(url: str) -> list[str]:
    try:
        q = urlparse(url).query
    except Exception:
        return []
    return sorted(parse_qs(q, keep_blank_values=True).keys())


def inventory(results: dict) -> dict:
    """Return {endpoints:[...], param_names:[...], counts:{...}} from results."""
    endpoints: list[dict] = []
    names: set[str] = set()
    seen: set[tuple] = set()

    def add(url, method, params, source):
        params = [p for p in params if p]
        if not params:
            return
        p = urlparse(url)
        key = (p.scheme, p.netloc, p.path, tuple(sorted(params)), method)
        if key in seen:
            return
        seen.add(key)
        for n in params:
            names.add(n)
        endpoints.append({"url": url, "host": p.hostname or "", "path": p.path or "/",
                          "method": method, "params": sorted(set(params)), "source": source})

    # 1. HTML forms from the HTTP probe
    for h in results.get("http", []) or []:
        for f in h.get("forms", []) or []:
            add(f.get("action", ""), f.get("method", "GET"), f.get("params", []), "form")

    # 2. parameterised URLs from URL intel (vuln buckets carry the query strings)
    ui = results.get("url_intel", {}) or {}
    for bucket, items in (ui.get("categories", {}) or {}).items():
        for it in items:
            url = it.get("url") if isinstance(it, dict) else it
            if url:
                add(url, "GET", _query_params(url), f"url:{bucket}")

    # 3. JS-extracted endpoints that carry a query string
    for ep in (results.get("jsanalyze", {}) or {}).get("endpoints", []) or []:
        if "?" in ep:
            add(ep, "GET", _query_params(ep), "js")

    endpoints.sort(key=lambda e: (-len(e["params"]), e["url"]))
    return {
        "endpoints": endpoints,
        "param_names": sorted(names),
        "counts": {"endpoints": len(endpoints), "unique_params": len(names)},
    }
