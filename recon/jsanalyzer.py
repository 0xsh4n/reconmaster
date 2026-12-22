"""JavaScript analyzer — fetch JS files and mine them for secrets and endpoints.

Pure Python, no external tools. For each discovered ``.js`` URL (from URL intel,
katana, or the HTTP fingerprint) it:

  * pulls the file (capped in count and size),
  * regex-scans for **secrets** (API keys, tokens, JWTs, private keys, …) with a
    high-signal pattern set to keep false positives down, and
  * extracts **endpoints / paths** (LinkFinder-style) — fresh URLs and API
    routes to feed back into testing.

Best-effort: a file that won't fetch is skipped, never fatal.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

import requests

from . import jslibs
from .utils import DEFAULT_UA, dedupe

# --------------------------------------------------------------------------- #
# Secret patterns — (label, compiled regex). Ordered high-confidence first.
# --------------------------------------------------------------------------- #
_SECRET_PATTERNS = [
    ("AWS access key id", r"AKIA[0-9A-Z]{16}"),
    ("AWS session/temp key", r"ASIA[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("Google OAuth token", r"ya29\.[0-9A-Za-z\-_]{20,}"),
    ("GitHub token", r"gh[pousr]_[0-9A-Za-z]{36,}"),
    ("GitLab PAT", r"glpat-[0-9A-Za-z\-_]{20,}"),
    ("Slack token", r"xox[baprs]-[0-9A-Za-z]{10,48}"),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"),
    ("Stripe live secret key", r"sk_live_[0-9A-Za-z]{24,}"),
    ("Stripe restricted key", r"rk_live_[0-9A-Za-z]{24,}"),
    ("Square access token", r"sq0atp-[0-9A-Za-z\-_]{22,}"),
    ("Twilio API key", r"SK[0-9a-fA-F]{32}"),
    ("SendGrid API key", r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}"),
    ("Mailgun key", r"key-[0-9a-zA-Z]{32}"),
    ("Facebook access token", r"EAACEdEose0cBA[0-9A-Za-z]+"),
    ("JWT", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("Firebase database URL", r"[a-z0-9.-]+\.firebaseio\.com"),
    ("Cloudinary URL", r"cloudinary://[0-9]{15}:[0-9A-Za-z\-_]+@[0-9A-Za-z\-_]+"),
    # Lower-confidence generic assignments — labelled so the UI can de-emphasise.
    ("Generic secret assignment",
     r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)"
     r"['\"\s]*[:=]\s*['\"]([0-9A-Za-z\-_./+=]{8,64})['\"]"),
]
_SECRET_RE = [(label, re.compile(pat)) for label, pat in _SECRET_PATTERNS]

# Raw detection pattern per type — reused by the nuclei template generator so a
# template can re-validate "a secret of this type is still exposed" WITHOUT ever
# embedding the actual secret value.
PATTERN_BY_TYPE = {label: pat for label, pat in _SECRET_PATTERNS}

# Baseline severity per secret type (critical|high|medium|low). The AI triage can
# refine these; this is the deterministic fallback when the AI step is off.
_SEVERITY_BY_TYPE = {
    "AWS access key id": "critical",
    "AWS session/temp key": "critical",
    "Google API key": "medium",
    "Google OAuth token": "high",
    "GitHub token": "critical",
    "GitLab PAT": "critical",
    "Slack token": "high",
    "Slack webhook": "medium",
    "Stripe live secret key": "critical",
    "Stripe restricted key": "high",
    "Square access token": "high",
    "Twilio API key": "high",
    "SendGrid API key": "high",
    "Mailgun key": "high",
    "Facebook access token": "high",
    "JWT": "medium",
    "Private key block": "critical",
    "Firebase database URL": "low",
    "Cloudinary URL": "high",
    "Generic secret assignment": "low",
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def baseline_severity(secret_type: str) -> str:
    """Deterministic severity for a secret type (fallback when AI triage is off)."""
    return _SEVERITY_BY_TYPE.get(secret_type, "medium")

# LinkFinder-style endpoint/path extraction (trimmed).  Template literals are
# included because modern bundles build API routes as `/api/employees/${id}`;
# the placeholder is normalised to a testable `{id}` token below.
_ENDPOINT_RE = re.compile(
    r"""(?:"|'|`)(
        (?:/|\.\./|\./)(?:[^"'`><,;|*()%^\\\[\]\s]|\$\{[^}]{0,80}\}){1,220}  # paths starting / ./ ../
        |[\w\-/]{1,}/[\w\-/]{1,}\.(?:php|asp|aspx|jsp|json|action|html?|do|js)(?:[?#][^"'`]*)?
        |[\w\-/]{1,}/[\w\-/]{3,}(?:[?#][^"'`]*)?                 # dir/dir style routes
        |[\w\-]{1,}\.(?:php|asp|aspx|jsp|json|action|do)(?:[?#][^"'`]*)?
    )(?:"|'|`)""",
    re.VERBOSE,
)

_IGNORE_ENDPOINT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|css|woff2?|ttf|eot|ico|mp4|map)$", re.I)


def normalize_endpoint(ep: str) -> str:
    """Turn a bundle route into a stable, testable endpoint shape.

    ``/api/employees/${a}/payslip`` -> ``/api/employees/{id}/payslip`` and
    ``/api/employees?${i}`` -> ``/api/employees``.  This keeps templated routes
    visible to the parameter inventory and the behavioral validators instead
    of dropping them because they contain a JavaScript expression.
    """
    s = (ep or "").strip()
    if not s:
        return ""
    s = re.sub(r"\$\{[^}]{0,120}\}", "{id}", s)
    # Query strings assembled entirely from template variables carry no testable
    # value; keep the route itself.
    s = re.sub(r"\?\{id\}$", "", s)
    s = re.sub(r"&?[^=&/?]+=\{id\}(?=&|$)", "", s)
    s = s.rstrip("?&")
    return s


def _scan_text(text: str, src_url: str) -> dict:
    secrets, endpoints = [], set()
    for label, rx in _SECRET_RE:
        for m in rx.finditer(text):
            val = m.group(0)
            if len(val) > 120:
                continue
            secrets.append({"type": label, "match": val[:120], "url": src_url,
                            "confidence": "low" if label.startswith("Generic") else "high",
                            "severity": baseline_severity(label)})
            if len(secrets) >= 60:
                break
    for m in _ENDPOINT_RE.finditer(text):
        ep = normalize_endpoint(m.group(1))
        if not ep or len(ep) > 180 or _IGNORE_ENDPOINT.search(ep):
            continue
        endpoints.add(ep)
        if len(endpoints) >= 400:
            break
    return {"secrets": secrets, "endpoints": sorted(endpoints)}


def scan_text(text: str, src_url: str = "") -> dict:
    """Public: scan arbitrary JS/source text for secrets + endpoints with the
    same patterns ``analyze`` uses. Lets callers (e.g. recovered source-map
    content) reuse the scanner without re-fetching."""
    return _scan_text(text or "", src_url)


def analyze(js_urls: list[str], max_files: int = 40, max_bytes: int = 2_000_000,
            workers: int = 12, timeout: float = 10.0, verify: bool = False,
            session=None) -> dict:
    """Fetch and scan up to ``max_files`` JS URLs. Returns a tidy findings dict."""
    urls = dedupe([u for u in js_urls if u and u.lower().startswith("http")])[:max_files]
    if not urls:
        return {"files_scanned": 0, "secrets": [], "endpoints": [], "per_file": [],
                "vulnerable_libs": []}

    def one(u):
        http = session or requests
        try:
            r = http.get(u, timeout=timeout, verify=verify, stream=True,
                         headers={"User-Agent": DEFAULT_UA})
            if r.status_code >= 400:
                r.close()
                return None
            body = r.raw.read(max_bytes, decode_content=True) if hasattr(r, "raw") else b""
            text = (body or b"").decode("utf-8", errors="ignore") or r.text[:max_bytes]
            r.close()
        except Exception:
            try:
                text = (session or requests).get(
                    u, timeout=timeout, verify=verify,
                    headers={"User-Agent": DEFAULT_UA}).text[:max_bytes]
            except Exception:
                return None
        found = _scan_text(text, u)
        return {"url": u, "bytes": len(text),
                "secrets": found["secrets"], "endpoints": found["endpoints"],
                "vuln_libs": jslibs.detect_in_text(u, text)}

    per_file, all_secrets, all_eps, all_libs = [], [], set(), []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for f in as_completed([pool.submit(one, u) for u in urls]):
            res = f.result()
            if not res:
                continue
            if res["secrets"] or res["endpoints"] or res["vuln_libs"]:
                per_file.append({"url": res["url"], "bytes": res["bytes"],
                                 "secret_count": len(res["secrets"]),
                                 "endpoint_count": len(res["endpoints"])})
            all_secrets.extend(res["secrets"])
            all_eps.update(res["endpoints"])
            all_libs.extend(res["vuln_libs"])

    # de-dupe secrets by (type, match)
    seen, dedup_secrets = set(), []
    for s in all_secrets:
        k = (s["type"], s["match"])
        if k not in seen:
            seen.add(k)
            dedup_secrets.append(s)

    # de-dupe vulnerable libraries by (library, version), highest severity first
    seen_lib, vuln_libs = set(), []
    for lib in all_libs:
        k = (lib["library"], lib["version"])
        if k not in seen_lib:
            seen_lib.add(k)
            vuln_libs.append(lib)
    vuln_libs.sort(key=lambda x: -SEVERITY_RANK.get(x.get("severity"), 0))

    return {
        "files_scanned": len(urls),
        "secrets": dedup_secrets,
        "endpoints": sorted(all_eps),
        "vulnerable_libs": vuln_libs,
        "per_file": sorted(per_file, key=lambda x: -(x["secret_count"] * 10 + x["endpoint_count"])),
    }
