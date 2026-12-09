"""Retire.js-style detection of known-vulnerable front-end JS libraries.

Checklist item #63 ("Check JS libraries for known CVEs"). This is pure analysis
of JavaScript the JS analyzer already fetched — it sends no new requests and
runs no external tool. It identifies a library + version (from the file name or
an in-file banner) and flags it when that version falls in a known-vulnerable
range. The dataset is a small curated high-signal set, not the full retire.js
database; treat a hit as a lead to confirm, not a proven vulnerability.
"""

from __future__ import annotations

import re

# Each entry: library name, a list of regexes that reveal "<lib> <version>",
# and vulnerable ranges "<below>" (exclusive upper bound) with a severity + note.
# Versions compare as dotted-integer tuples. Ranges are deliberately conservative.
_LIB_PATTERNS: dict[str, list[str]] = {
    "jquery": [
        r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"jQuery\s+JavaScript\s+Library\s+v(\d+\.\d+\.\d+)",
        r"jQuery\s+v(\d+\.\d+\.\d+)",
    ],
    "jquery-ui": [
        r"jquery[-.]ui[-.](\d+\.\d+\.\d+)",
        r"jQuery\s+UI\s+-?\s*v?(\d+\.\d+\.\d+)",
    ],
    "angular": [  # AngularJS 1.x
        r"angular[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"angular\.version\s*=\s*\{\s*full:\s*[\"'](\d+\.\d+\.\d+)",
        r"AngularJS\s+v(\d+\.\d+\.\d+)",
    ],
    "bootstrap": [
        r"bootstrap[-.](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)",
        r"Bootstrap\s+v(\d+\.\d+\.\d+)",
    ],
    "lodash": [
        r"lodash[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"lodash[@ ]v?(\d+\.\d+\.\d+)",
        r"@license\s+lodash\s+(?:v)?(\d+\.\d+\.\d+)",
    ],
    "moment": [
        r"moment[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"//!\s*moment\.js\s+version\s*:\s*(\d+\.\d+\.\d+)",
        r"moment\.version\s*=\s*[\"'](\d+\.\d+\.\d+)",
    ],
    "handlebars": [
        r"handlebars[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"Handlebars\.VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)",
    ],
    "dompurify": [
        r"(?:purify|dompurify)[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"DOMPurify\.version\s*=\s*[\"'](\d+\.\d+\.\d+)",
    ],
    "vue": [
        r"vue[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
        r"Vue\.version\s*=\s*[\"'](\d+\.\d+\.\d+)",
    ],
    "axios": [
        r"axios[-.](\d+\.\d+\.\d+)(?:\.min)?\.js",
    ],
}

# library -> list of (below_version, severity, cve/note). First matching wins.
_VULN_RANGES: dict[str, list[tuple[str, str, str]]] = {
    "jquery": [
        ("1.9.0", "medium", "CVE-2012-6708 / CVE-2015-9251 — XSS via $() selector & cross-domain ajax"),
        ("3.0.0", "medium", "CVE-2015-9251 / CVE-2019-11358 — XSS & prototype pollution"),
        ("3.4.0", "medium", "CVE-2019-11358 — jQuery.extend prototype pollution"),
        ("3.5.0", "medium", "CVE-2020-11022 / CVE-2020-11023 — XSS via htmlPrefilter"),
    ],
    "jquery-ui": [
        ("1.12.0", "medium", "CVE-2016-7103 — XSS in dialog closeText"),
        ("1.13.0", "medium", "CVE-2021-41182/41183/41184 — XSS in several widgets"),
    ],
    "angular": [
        ("1.6.3", "medium", "Multiple AngularJS 1.x sandbox-bypass / XSS issues"),
        ("1.8.0", "medium", "CVE-2019-10768 / CVE-2020-7676 — prototype pollution & XSS"),
    ],
    "bootstrap": [
        ("3.4.0", "medium", "CVE-2018-14041/14042 — XSS in data-* attributes"),
        ("4.3.1", "medium", "CVE-2019-8331 — XSS in tooltip/popover data-template"),
    ],
    "lodash": [
        ("4.17.5", "high", "CVE-2018-3721 — prototype pollution"),
        ("4.17.12", "high", "CVE-2019-10744 — defaultsDeep prototype pollution"),
        ("4.17.21", "high", "CVE-2020-8203 / CVE-2021-23337 — prototype pollution & command injection"),
    ],
    "moment": [
        ("2.29.2", "medium", "CVE-2022-24785 — path traversal in locale loading"),
        ("2.29.4", "high", "CVE-2022-31129 — ReDoS in string parsing"),
    ],
    "handlebars": [
        ("4.3.0", "high", "CVE-2019-19919 / CVE-2019-20920 — prototype pollution → RCE in some setups"),
        ("4.7.7", "high", "CVE-2021-23369 / CVE-2021-23383 — template RCE / prototype pollution"),
    ],
    "dompurify": [
        ("2.0.17", "high", "CVE-2020-26870 — mXSS bypass"),
        ("2.2.9", "high", "CVE-2021-... mutation XSS bypasses"),
        ("2.4.0", "medium", "Several sanitizer bypasses fixed through 2.4.x"),
    ],
    "vue": [
        ("2.6.11", "low", "Known ReDoS / template issues in older 2.x"),
    ],
    "axios": [
        ("0.21.1", "high", "CVE-2020-28168 — SSRF via redirect; CVE-2021-3749 ReDoS"),
        ("0.21.4", "medium", "CVE-2021-3749 — ReDoS in trim"),
        ("1.6.0", "medium", "CVE-2023-45857 — CSRF token leak via cross-site redirect"),
    ],
}


def _ver_tuple(v: str) -> tuple[int, ...]:
    parts = []
    for p in v.split("."):
        m = re.match(r"\d+", p)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts)


def _lt(a: str, b: str) -> bool:
    ta, tb = _ver_tuple(a), _ver_tuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


def detect_in_text(url: str, text: str) -> list[dict]:
    """Return vulnerable-library findings for one JS file (url + its content)."""
    hay = f"{url}\n{text[:200_000]}"
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for lib, patterns in _LIB_PATTERNS.items():
        version = None
        for pat in patterns:
            m = re.search(pat, hay, re.I)
            if m:
                version = m.group(1)
                break
        if not version:
            continue
        for below, severity, note in _VULN_RANGES.get(lib, []):
            if _lt(version, below):
                key = (lib, version)
                if key in seen:
                    break
                seen.add(key)
                out.append({
                    "library": lib,
                    "version": version,
                    "severity": severity,
                    "fixed_in": below,
                    "note": note,
                    "url": url,
                })
                break  # first (lowest) matching range is enough
    return out


def scan(files: list[dict]) -> list[dict]:
    """Scan a list of ``{"url":..., "content":...}`` JS files for vulnerable libs.

    De-duplicates by (library, version) across all files so one library used on
    many pages is reported once, keeping the first URL it was seen on.
    """
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for f in files:
        for hit in detect_in_text(f.get("url", ""), f.get("content", "") or ""):
            key = (hit["library"], hit["version"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(hit)
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings.sort(key=lambda x: -rank.get(x["severity"], 0))
    return findings
