"""Attack-surface mining: subdomain takeover + JavaScript source-map recovery.

Two surface-expansion techniques the engine didn't have (it already enumerates
subdomains and mines minified JS for secrets/endpoints):

* **Subdomain takeover** — a subdomain whose DNS still points at a third-party
  service (GitHub Pages, S3, Heroku, Azure, Fastly, Netlify, …) where the
  backing resource no longer exists can be *claimed* by anyone. Detection is
  fingerprint-based: the service serves a tell-tale "no such app / bucket / site"
  body. We detect the dangling pointer; we never claim it (that would be
  intrusive and out of scope), so findings are reported as needs-validation.

* **Source-map recovery** — a production bundle that ships (or references) its
  ``.map`` leaks the *original, unminified* source tree via ``sources`` and
  often the full code via ``sourcesContent``. That is both an information
  disclosure in itself and a far richer input for the existing secret/endpoint
  scanner than the minified bundle. This module finds and parses the map and
  flags interesting original paths; the engine re-scans the recovered content.

Pure and deterministic: fingerprints, detection oracles, source-map URL
discovery/parsing and the finding synthesis live here; the engine does the HTTP.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import urljoin

__all__ = [
    "TAKEOVER_FINGERPRINTS", "classify_cname", "detect_takeover", "synthesize_takeover_finding",
    "find_sourcemap_url", "is_inline_sourcemap", "decode_inline_sourcemap",
    "resolve_sourcemap_url", "parse_sourcemap", "interesting_sources",
    "synthesize_sourcemap_finding",
]

# ════════════════════════════════════════════════════════════ subdomain takeover
# vulnerable: True = dangling resource is directly claimable; "edge" = provider
# needs a manual claim check (shared-domain / verification), lower confidence.
TAKEOVER_FINGERPRINTS: list[dict] = [
    {"service": "GitHub Pages", "cname": ["github.io"], "vulnerable": True,
     "fingerprints": ["There isn't a GitHub Pages site here",
                      "For root URLs (like http://example.com/) you must provide an index.html file"]},
    {"service": "AWS/S3", "cname": ["s3.amazonaws.com", "s3-website", "amazonaws.com"], "vulnerable": True,
     "fingerprints": ["NoSuchBucket", "The specified bucket does not exist"]},
    {"service": "Heroku", "cname": ["herokuapp.com", "herokudns.com", "herokussl.com"], "vulnerable": "edge",
     "fingerprints": ["No such app", "herokucdn.com/error-pages/no-such-app.html"]},
    {"service": "Fastly", "cname": ["fastly.net"], "vulnerable": "edge",
     "fingerprints": ["Fastly error: unknown domain"]},
    {"service": "Shopify", "cname": ["myshopify.com"], "vulnerable": "edge",
     "fingerprints": ["Sorry, this shop is currently unavailable"]},
    {"service": "Tumblr", "cname": ["domains.tumblr.com"], "vulnerable": True,
     "fingerprints": ["Whatever you were looking for doesn't currently exist at this address",
                      "There's nothing here."]},
    {"service": "Surge.sh", "cname": ["surge.sh"], "vulnerable": True,
     "fingerprints": ["project not found"]},
    {"service": "Bitbucket", "cname": ["bitbucket.io"], "vulnerable": True,
     "fingerprints": ["Repository not found"]},
    {"service": "Pantheon", "cname": ["pantheonsite.io"], "vulnerable": True,
     "fingerprints": ["The gods are wise", "404 error unknown site"]},
    {"service": "Ghost", "cname": ["ghost.io"], "vulnerable": "edge",
     "fingerprints": ["The thing you were looking for is no longer here"]},
    {"service": "Webflow", "cname": ["proxy-ssl.webflow.com", "webflow.io"], "vulnerable": "edge",
     "fingerprints": ["The page you are looking for doesn't exist or has been moved"]},
    {"service": "Netlify", "cname": ["netlify.app", "netlify.com"], "vulnerable": "edge",
     "fingerprints": ["Not Found - Request ID"]},
    {"service": "Azure", "cname": ["azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net",
                                   "blob.core.windows.net", "azureedge.net"], "vulnerable": True,
     "fingerprints": ["404 Web Site not found"]},
    {"service": "Read the Docs", "cname": ["readthedocs.io"], "vulnerable": True,
     "fingerprints": ["unknown to Read the Docs"]},
    {"service": "Unbounce", "cname": ["unbouncepages.com"], "vulnerable": "edge",
     "fingerprints": ["The requested URL was not found on this server"]},
]


def classify_cname(cname: str) -> dict | None:
    """Return the service a CNAME points at, if it is a known takeover target."""
    c = (cname or "").lower()
    if not c:
        return None
    for svc in TAKEOVER_FINGERPRINTS:
        if any(pat in c for pat in svc["cname"]):
            return svc
    return None


def detect_takeover(host: str, body: str, *, cname: str = "",
                    status: int | None = None, nxdomain: bool = False) -> dict:
    """Decide whether a subdomain looks claimable.

    If a CNAME is known it narrows the candidate services; otherwise the body is
    scanned against every service fingerprint. A dangling NXDOMAIN CNAME to a
    directly-claimable service is itself a hit. We never claim the resource, so
    the verdict is a detection, reported as needs-validation by the engine."""
    body = body or ""
    svc = classify_cname(cname) if cname else None
    candidates = [svc] if svc else TAKEOVER_FINGERPRINTS

    if cname and svc and nxdomain and svc["vulnerable"] is True:
        return {"service": svc["service"], "verdict": "vulnerable", "confidence": "needs-validation",
                "evidence": f"CNAME to {cname} ({svc['service']}) resolves NXDOMAIN — the backing resource is gone and claimable.",
                "cname": cname}

    for s in candidates:
        for fp in s["fingerprints"]:
            if fp in body:
                verdict = "vulnerable" if s["vulnerable"] is True else "edge"
                return {"service": s["service"], "verdict": verdict, "confidence": "needs-validation",
                        "evidence": f"{s['service']} served its unclaimed-resource fingerprint: \"{fp}\".",
                        "cname": cname, "matched": fp, "status": status}
    return {"service": svc["service"] if svc else None, "verdict": "not_vulnerable",
            "confidence": "info", "evidence": "", "cname": cname}


def synthesize_takeover_finding(host: str, detection: dict) -> dict:
    svc = detection.get("service") or "a third-party service"
    edge = detection.get("verdict") == "edge"
    return {
        "category": "Subdomain takeover",
        "title": f"Potential subdomain takeover of {host} ({svc})"[:180],
        "url": f"https://{host}/", "endpoint": f"https://{host}/", "method": "GET",
        "severity": "medium" if edge else "high",
        "confidence": "needs-validation",
        "validation_method": "dangling third-party service fingerprint",
        "evidence": detection.get("evidence", ""),
        "request_evidence": f"GET https://{host}/",
        "response_evidence": f"service fingerprint: {detection.get('matched', '')}".strip(),
        "reproduction_steps": [
            f"Resolve {host} and observe it points at {svc} ({detection.get('cname') or 'dangling CNAME'}).",
            f"Request https://{host}/ and observe the unclaimed-resource response ({detection.get('evidence', '')}).",
            f"Register/claim the {svc} resource to serve attacker content on {host} (do NOT do this outside an authorized test).",
        ],
        "description": (f"The subdomain {host} points at {svc} but the backing resource no longer exists, "
                        "so an attacker can claim it and serve content from the trusted subdomain "
                        "(phishing, cookie theft, OAuth-redirect and CSP bypass)."),
        "remediation": f"Remove the dangling DNS record for {host}, or re-claim the {svc} resource. Audit DNS for other dangling pointers.",
        "source": "surface_mining",
        "wstg": "WSTG-CONF-10", "cwe": "CWE-350",
    }


# ════════════════════════════════════════════════════════════ source-map recovery
_SOURCEMAP_RX = re.compile(r"(?://|/\*)[#@]\s*sourceMappingURL=([^\s*]+)")


def find_sourcemap_url(js_text: str) -> str | None:
    """The sourceMappingURL referenced by a JS bundle (last wins), or None."""
    m = list(_SOURCEMAP_RX.finditer(js_text or ""))
    return m[-1].group(1).strip() if m else None


def is_inline_sourcemap(ref: str) -> bool:
    return (ref or "").startswith("data:")


def decode_inline_sourcemap(ref: str) -> str | None:
    """Decode a ``data:application/json;base64,…`` inline source map to text."""
    if not is_inline_sourcemap(ref) or "," not in ref:
        return None
    meta, _, payload = ref.partition(",")
    try:
        if "base64" in meta:
            return base64.b64decode(payload).decode("utf-8", "ignore")
        from urllib.parse import unquote
        return unquote(payload)
    except (binascii.Error, ValueError):
        return None


def resolve_sourcemap_url(js_url: str, ref: str) -> str:
    """Absolute URL of a (non-inline) source map referenced from a JS file."""
    return urljoin(js_url, ref)


def parse_sourcemap(map_text: str) -> dict:
    """Parse a source map into its original source tree and embedded content."""
    try:
        data = json.loads(map_text)
    except (ValueError, TypeError):
        return {"error": "not valid JSON", "sources": [], "sources_count": 0,
                "has_content": False, "sources_content": {}}
    sources = [str(s) for s in (data.get("sources") or [])]
    contents = data.get("sourcesContent") or []
    sources_content: dict[str, str] = {}
    for i, src in enumerate(sources):
        if i < len(contents) and isinstance(contents[i], str) and contents[i]:
            sources_content[src] = contents[i]
    return {
        "version": data.get("version"),
        "sources": sources,
        "sources_count": len(sources),
        "has_content": bool(sources_content),
        "sources_content": sources_content,
    }


_INTERESTING_RX = re.compile(
    r"(?i)(\.env|config|secret|credential|api[_-]?key|token|password|auth|"
    r"server|backend|internal|admin|private|/src/|\.key|\.pem)")
_BORING_RX = re.compile(r"(?i)(node_modules|/vendor/|webpack/bootstrap|/dist/vendor|"
                        r"polyfill|runtime|core-js|regenerator|/lib/dom)")


def interesting_sources(sources: list[str]) -> list[dict]:
    """Original source paths worth a human's attention (server-side / secrets /
    config), excluding library noise."""
    out: list[dict] = []
    for s in sources or []:
        if _BORING_RX.search(s):
            continue
        m = _INTERESTING_RX.search(s)
        if m:
            out.append({"path": s, "reason": m.group(0)})
    return out


def synthesize_sourcemap_finding(js_url: str, map_url: str, parsed: dict,
                                 flagged: list[dict] | None = None) -> dict:
    flagged = flagged or []
    has_content = parsed.get("has_content")
    n = parsed.get("sources_count", 0)
    sev = "medium" if (has_content or flagged) else "low"
    ev = f"Source map {map_url} exposes {n} original source path(s)"
    if has_content:
        ev += " with embedded original (unminified) source code"
    if flagged:
        ev += f"; interesting: {', '.join(x['path'] for x in flagged[:5])}"
    return {
        "category": "Source map exposed",
        "title": f"Exposed JavaScript source map reveals original sources ({js_url})"[:180],
        "url": map_url, "endpoint": map_url, "method": "GET",
        "severity": sev,
        "confidence": "confirmed",
        "validation_method": "source map fetch + parse",
        "evidence": ev + ".",
        "request_evidence": f"GET {map_url}",
        "response_evidence": f"{n} sources; sourcesContent={'present' if has_content else 'absent'}",
        "reproduction_steps": [
            f"Fetch the bundle {js_url} and read its sourceMappingURL.",
            f"Fetch {map_url} and parse the JSON source map.",
            "Recover the original source tree (and code, if sourcesContent is present) for review.",
        ],
        "description": ("A production build exposes its source map, disclosing the original, unminified "
                        "source tree and often the full code — aiding further attacks and leaking internal "
                        "structure, comments and sometimes secrets."),
        "remediation": "Do not deploy .map files to production, or restrict them; strip sourceMappingURL from shipped bundles.",
        "source": "surface_mining",
        "wstg": "WSTG-CONF-05", "cwe": "CWE-540",
        "flagged_sources": flagged,
    }
