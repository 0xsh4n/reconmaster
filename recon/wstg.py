"""OWASP WSTG knowledge base — grounding, coverage and finding tags.

Phase-2 grounding for the agentic brain. Three jobs:

* **Coverage** — map a target's discovered surface to the WSTG test cases that
  apply, then score each one ``covered`` / ``partial`` / ``blocked`` / ``manual``
  from what the agent actually exercised. This mirrors :mod:`recon.checklist`
  (which scores the *recon* checklist) but for the *active security-testing*
  axis, so "the agent tested the app" becomes "here are the WSTG cases it tried,
  and the ones it did not and why".
* **Retrieval** — hand the planner/brain the applicable, actively-testable cases
  as grounded context so it tests systematically instead of guessing.
* **Tags** — map an engine finding's category to its WSTG ID + CWE so every
  finding is traceable to the methodology.

Source
------
Test IDs and names are verbatim from the OWASP Web Security Testing Guide
checklist (https://github.com/OWASP/wstg, ``checklists/checklist.md``, licensed
CC-BY-SA 4.0), fetched 2026-12-18. The ``surfaces`` / ``cwe`` / ``cap`` fields
are Bountrex's own engineering mapping, not part of WSTG.
"""

from __future__ import annotations

from typing import Any

WSTG_SOURCE = ("OWASP Web Security Testing Guide (github.com/OWASP/wstg, "
               "CC-BY-SA 4.0), checklist fetched 2026-12-18")

# --------------------------------------------------------------------------- #
# Surfaces. A case applies to a target when its surfaces intersect the target's
# discovered surfaces. "generic" always applies.
# --------------------------------------------------------------------------- #
SURFACES = ("web", "api", "graphql", "client", "infra",
            "crypto", "auth", "session", "wasm", "generic")

# Capability that *actively* exercises a case, mapped to what the engine has:
#   recon              — covered by the passive/active recon phase (scanner)
#   sqli_validate / xss_validate / traversal_validate — deterministic validators
#   http_get           — the brain's fetch-and-observe primitive (authz/api/config)
#   discover_api_routes— generic REST surface discovery
#   cors / tls         — dedicated checks already in the pipeline
#   browser            — needs real browser execution (browser_render / dom_xss_probe)
#   oast               — needs an out-of-band listener (oob_probe / interactsh_oob)
#   "" (empty)         — manual analysis / human judgement
_BROWSER = "browser"
_OAST = "oast"
# These abstract case tokens are resolved by the real capabilities below. A case
# is covered when one of its aliased caps was exercised this run; otherwise it is
# reported as blocked (the specialized cap exists but did not run this assessment).
_CAP_ALIASES: dict[str, set[str]] = {
    _BROWSER: {"browser_render", "dom_xss_probe"},
    _OAST: {"oob_probe", "interactsh_oob"},
}
_SPECIALIZED_CAPS = {_BROWSER, _OAST}

# Caps where *running the tool is itself the test* for that case, so exercising
# the cap counts as covered. The generic `http_get` primitive is deliberately
# NOT here: fetching endpoints does not prove a specific case (e.g. BOLA) was
# tested, so an http_get-only case is "partial" until a finding credits it. This
# keeps coverage honest rather than inflated.
_DEDICATED_CAPS = {"sqli_validate", "xss_validate", "cors_validate", "tls",
                   "discover_api_routes", "recon"}
_BLOCKED_WHY = {
    _BROWSER: "needs the browser capability (browser_render/dom_xss_probe), not run this assessment",
    _OAST: "needs the out-of-band probe (oob_probe/interactsh_oob), not run this assessment",
}

_CATEGORIES = {
    "INFO": "Information Gathering",
    "CONF": "Configuration and Deployment Management",
    "IDNT": "Identity Management",
    "ATHN": "Authentication",
    "ATHZ": "Authorization",
    "SESS": "Session Management",
    "INJT": "Injection",
    "ERRH": "Error Handling",
    "CRYP": "Weak Cryptography",
    "BUSL": "Business Logic",
    "CLNT": "Client-side",
    "APIT": "API Testing",
    "WASM": "WebAssembly Testing",
}

# (id, name, surfaces, cwe, cap). name/id verbatim from WSTG; the rest is ours.
_CASES: list[tuple[str, str, tuple[str, ...], tuple[int, ...], str]] = [
    # -- Information Gathering ------------------------------------------------
    ("WSTG-INFO-01", "Conduct Search Engine Reconnaissance for Information Leakage", ("generic",), (), "recon"),
    ("WSTG-INFO-02", "Fingerprint Web Server", ("web",), (), "recon"),
    ("WSTG-INFO-03", "Review Webserver Metafiles for Information Leakage", ("web",), (540,), "recon"),
    ("WSTG-INFO-04", "Attack Surface Identification", ("web", "api"), (), "discover_api_routes"),
    ("WSTG-INFO-05", "Review Web Page Content for Information Leakage", ("web",), (200,), "recon"),
    ("WSTG-INFO-06", "Identify Application Entry Points", ("web", "api"), (), "discover_api_routes"),
    ("WSTG-INFO-07", "Map Execution Paths Through Application", ("web",), (), "recon"),
    ("WSTG-INFO-08", "Fingerprint Web Application Framework", ("web",), (), "recon"),
    ("WSTG-INFO-09", "Map Application Architecture", ("web",), (), ""),
    # -- Configuration and Deployment Management ------------------------------
    ("WSTG-CONF-01", "Network Infrastructure Configuration", ("infra",), (), ""),
    ("WSTG-CONF-02", "Application Platform Configuration", ("web",), (16,), "http_get"),
    ("WSTG-CONF-03", "Review Old Backup and Unreferenced Files for Sensitive Information", ("web",), (530,), "http_get"),
    ("WSTG-CONF-04", "Enumerate Infrastructure and Application Admin Interfaces", ("web",), (), "http_get"),
    ("WSTG-CONF-05", "HTTP Methods", ("web", "api"), (650,), "http_get"),
    ("WSTG-CONF-06", "HTTP Strict Transport Security", ("web",), (319,), "http_get"),
    ("WSTG-CONF-07", "File Permissions", ("infra",), (732,), ""),
    ("WSTG-CONF-08", "Subdomain Takeover", ("infra",), (), "recon"),
    ("WSTG-CONF-09", "Cloud Storage", ("infra",), (), "recon"),
    ("WSTG-CONF-10", "Content Security Policy", ("web",), (693,), "http_get"),
    ("WSTG-CONF-11", "Path Confusion", ("web",), (), "http_get"),
    ("WSTG-CONF-12", "Additional Browser Security Controls", ("web",), (693,), "http_get"),
    ("WSTG-CONF-13", "Feature Flag Security Bypass", ("web",), (), ""),
    ("WSTG-CONF-14", "Web Cache Poisoning", ("web",), (525,), _OAST),
    # -- Identity Management --------------------------------------------------
    ("WSTG-IDNT-01", "Role Definitions", ("web",), (), ""),
    ("WSTG-IDNT-02", "User Registration Process", ("web",), (), ""),
    ("WSTG-IDNT-03", "Account Provisioning Process", ("web",), (), ""),
    ("WSTG-IDNT-04", "Account Enumeration and Guessable User Account", ("web", "api"), (204,), "http_get"),
    ("WSTG-IDNT-05", "Email Address Verification", ("web",), (), ""),
    # -- Authentication -------------------------------------------------------
    ("WSTG-ATHN-01", "Default Credentials", ("web", "auth"), (1392,), "http_get"),
    ("WSTG-ATHN-02", "Weak Lock Out Mechanism", ("web", "auth"), (307,), "http_get"),
    ("WSTG-ATHN-03", "Bypassing Authentication Schema", ("web", "api", "auth"), (287,), "http_get"),
    ("WSTG-ATHN-04", "Vulnerable Remember Password", ("web", "auth"), (522,), ""),
    ("WSTG-ATHN-05", "Browser Cache Weaknesses", ("web",), (525,), _BROWSER),
    ("WSTG-ATHN-06", "Weak Authentication Methods", ("web", "auth"), (326,), ""),
    ("WSTG-ATHN-07", "Weak Security Question Answer", ("web", "auth"), (640,), ""),
    ("WSTG-ATHN-08", "Weak Password Change or Reset Functionalities", ("web", "auth"), (640,), "http_get"),
    ("WSTG-ATHN-09", "Weaker Authentication in Alternative Channel", ("web", "auth"), (287,), ""),
    ("WSTG-ATHN-10", "Multi-Factor Authentication (MFA)", ("web", "auth"), (308,), ""),
    ("WSTG-ATHN-11", "SAML Authentication", ("web", "auth"), (287,), ""),
    ("WSTG-ATHN-12", "Passkeys and WebAuthn", ("web", "auth"), (), ""),
    ("WSTG-ATHN-13", "OpenID Connect Relying Party", ("web", "auth"), (287,), ""),
    # -- Authorization --------------------------------------------------------
    ("WSTG-ATHZ-01", "Directory Traversal and File Include", ("web", "api"), (22, 98), "traversal_validate"),
    ("WSTG-ATHZ-02", "Bypassing Authorization Schema", ("web", "api"), (285,), "http_get"),
    ("WSTG-ATHZ-03", "Privilege Escalation", ("web", "api"), (269,), "http_get"),
    ("WSTG-ATHZ-04", "Insecure Direct Object References", ("web", "api"), (639,), "http_get"),
    ("WSTG-ATHZ-05", "OAuth Weaknesses", ("web", "api", "auth"), (285,), ""),
    # -- Session Management ---------------------------------------------------
    ("WSTG-SESS-01", "Session Management Schema", ("web", "session"), (384,), "http_get"),
    ("WSTG-SESS-02", "Cookies Attributes", ("web", "session"), (614, 1004), "http_get"),
    ("WSTG-SESS-03", "Session Fixation", ("web", "session"), (384,), "http_get"),
    ("WSTG-SESS-04", "Exposed Session Variables", ("web", "session"), (598,), "http_get"),
    ("WSTG-SESS-05", "Cross Site Request Forgery", ("web", "session"), (352,), "http_get"),
    ("WSTG-SESS-06", "Logout Functionality", ("web", "session"), (613,), "http_get"),
    ("WSTG-SESS-07", "Session Timeout", ("web", "session"), (613,), ""),
    ("WSTG-SESS-08", "Session Puzzling", ("web", "session"), (841,), ""),
    ("WSTG-SESS-09", "Session Hijacking", ("web", "session"), (294,), ""),
    ("WSTG-SESS-10", "JSON Web Tokens", ("web", "api", "session"), (347,), "http_get"),
    ("WSTG-SESS-11", "Concurrent Sessions", ("web", "session"), (), ""),
    # -- Injection ------------------------------------------------------------
    ("WSTG-INJT-01", "SQL Injection", ("web", "api"), (89,), "sqli_validate"),
    ("WSTG-INJT-02", "NoSQL Injection", ("web", "api"), (943,), "http_get"),
    ("WSTG-INJT-03", "LDAP Injection", ("web",), (90,), "http_get"),
    ("WSTG-INJT-04", "XPath Injection", ("web",), (643,), "http_get"),
    ("WSTG-INJT-05", "Code Injection", ("web", "api"), (94,), _OAST),
    ("WSTG-INJT-06", "Command Injection", ("web", "api"), (78,), _OAST),
    ("WSTG-INJT-07", "Server-side Template Injection", ("web", "api"), (1336,), _OAST),
    ("WSTG-INJT-08", "SSI Injection", ("web",), (97,), "http_get"),
    ("WSTG-INJT-09", "Format String Injection", ("web",), (134,), ""),
    ("WSTG-INJT-10", "XML Injection", ("web", "api"), (91,), "http_get"),
    ("WSTG-INJT-11", "JSON Parser Differentials", ("api",), (), "http_get"),
    ("WSTG-INJT-12", "CSV Injection", ("web",), (1236,), ""),
    ("WSTG-INJT-13", "Insecure Deserialization", ("web", "api"), (502,), _OAST),
    ("WSTG-INJT-14", "Server-side Document Rendering Injection", ("web", "api"), (), _OAST),
    ("WSTG-INJT-15", "Prototype Pollution", ("web", "client"), (1321,), "http_get"),
    ("WSTG-INJT-16", "Mass Assignment", ("web", "api"), (915,), "http_get"),
    ("WSTG-INJT-17", "Unicode Normalization and Case Mapping", ("web",), (176,), ""),
    ("WSTG-INJT-18", "HTTP Parameter Pollution", ("web", "api"), (235,), "http_get"),
    ("WSTG-INJT-19", "HTTP Response Splitting", ("web",), (113,), "http_get"),
    ("WSTG-INJT-20", "HTTP Request Smuggling", ("web",), (444,), ""),
    ("WSTG-INJT-21", "Host Header Injection", ("web",), (644,), "http_get"),
    ("WSTG-INJT-22", "IMAP SMTP Injection", ("web",), (93,), ""),
    ("WSTG-INJT-23", "Server-Side Request Forgery", ("web", "api"), (918,), _OAST),
    ("WSTG-INJT-24", "Server-side URL Redirect", ("web", "api"), (601,), "http_get"),
    ("WSTG-INJT-25", "Regular Expression Denial of Service", ("web", "api"), (1333,), ""),
    # -- Error Handling -------------------------------------------------------
    ("WSTG-ERRH-01", "Improper Error Handling", ("web", "api"), (209,), "http_get"),
    # -- Weak Cryptography ----------------------------------------------------
    ("WSTG-CRYP-01", "Weak Transport Layer Security", ("crypto",), (326,), "tls"),
    ("WSTG-CRYP-02", "Padding Oracle", ("crypto",), (209,), ""),
    ("WSTG-CRYP-03", "Sensitive Information Sent via Unencrypted Channels", ("web", "crypto"), (319,), "http_get"),
    ("WSTG-CRYP-04", "Weak Cryptographic Primitives", ("crypto",), (327,), ""),
    # -- Business Logic -------------------------------------------------------
    ("WSTG-BUSL-01", "Business Logic Data Validation", ("web", "api"), (840,), ""),
    ("WSTG-BUSL-02", "Ability to Forge Requests", ("web", "api"), (602,), "http_get"),
    ("WSTG-BUSL-03", "Integrity Checks", ("web", "api"), (345,), ""),
    ("WSTG-BUSL-04", "Process Timing", ("web",), (208,), ""),
    ("WSTG-BUSL-05", "Number of Times a Function Can Be Used Limits", ("web", "api"), (837,), ""),
    ("WSTG-BUSL-06", "Circumvention of Work Flows", ("web",), (840,), ""),
    ("WSTG-BUSL-07", "Defenses Against Application Misuse", ("web",), (799,), ""),
    ("WSTG-BUSL-08", "Upload of Unexpected File Types", ("web", "api"), (434,), "http_get"),
    ("WSTG-BUSL-09", "Upload of Malicious Files", ("web", "api"), (434,), ""),
    ("WSTG-BUSL-10", "Payment Functionality", ("web", "api"), (840,), ""),
    ("WSTG-BUSL-11", "Denial of Inventory", ("web", "api"), (837,), ""),
    # -- Client-side ----------------------------------------------------------
    ("WSTG-CLNT-01", "Cross Site Scripting", ("web", "client"), (79,), "xss_validate"),
    ("WSTG-CLNT-02", "JavaScript Execution", ("client",), (95,), _BROWSER),
    ("WSTG-CLNT-03", "HTML Injection", ("web", "client"), (79,), "xss_validate"),
    ("WSTG-CLNT-04", "Client-side URL Redirect", ("web", "client"), (601,), "http_get"),
    ("WSTG-CLNT-05", "CSS Injection", ("client",), (), _BROWSER),
    ("WSTG-CLNT-06", "Client-side Resource Manipulation", ("client",), (), _BROWSER),
    ("WSTG-CLNT-07", "Cross Origin Resource Sharing", ("web", "api", "client"), (942,), "cors_validate"),
    ("WSTG-CLNT-08", "Clickjacking", ("web", "client"), (1021,), "http_get"),
    ("WSTG-CLNT-09", "WebSockets", ("client",), (1385,), _BROWSER),
    ("WSTG-CLNT-10", "Web Messaging", ("client",), (345,), _BROWSER),
    ("WSTG-CLNT-11", "Browser Storage", ("client",), (922,), _BROWSER),
    ("WSTG-CLNT-12", "Cross Site Script Inclusion", ("client",), (), _BROWSER),
    ("WSTG-CLNT-13", "Reverse Tabnabbing", ("web", "client"), (1022,), "http_get"),
    ("WSTG-CLNT-14", "Client-side Template Injection", ("client",), (1336,), _BROWSER),
    ("WSTG-CLNT-15", "DOM Clobbering", ("client",), (), _BROWSER),
    ("WSTG-CLNT-16", "Cross-Site Leaks", ("client",), (), _BROWSER),
    ("WSTG-CLNT-17", "Client-side Path Traversal", ("client",), (22,), _BROWSER),
    ("WSTG-CLNT-18", "Service Workers", ("client",), (), _BROWSER),
    ("WSTG-CLNT-19", "DNS Rebinding", ("client",), (350,), _BROWSER),
    ("WSTG-CLNT-20", "Server-Sent Events", ("client",), (), _BROWSER),
    # -- API Testing ----------------------------------------------------------
    ("WSTG-APIT-01", "API Reconnaissance", ("api",), (), "discover_api_routes"),
    ("WSTG-APIT-02", "API Broken Object Level Authorization", ("api",), (639,), "http_get"),
    ("WSTG-APIT-03", "Excessive Data Exposure", ("api",), (213,), "http_get"),
    ("WSTG-APIT-04", "API Broken Function Level Authorization", ("api",), (285,), "http_get"),
    ("WSTG-APIT-05", "Testing API Authentication Mechanisms", ("api",), (287,), "http_get"),
    ("WSTG-APIT-06", "API Rate Limiting and Resource Consumption", ("api",), (770,), ""),
    ("WSTG-APIT-07", "API Mass Assignment", ("api",), (915,), "http_get"),
    ("WSTG-APIT-08", "GraphQL", ("graphql", "api"), (), "http_get"),
    ("WSTG-APIT-09", "Inbound Webhooks", ("api",), (918,), ""),
    ("WSTG-APIT-10", "gRPC", ("api",), (), ""),
    # -- WebAssembly ----------------------------------------------------------
    ("WSTG-WASM-01", "WebAssembly Reconnaissance", ("wasm",), (), ""),
    ("WSTG-WASM-02", "WebAssembly Static Analysis", ("wasm",), (), ""),
    ("WSTG-WASM-03", "WebAssembly Dynamic Analysis", ("wasm",), (), _BROWSER),
    ("WSTG-WASM-04", "WebAssembly Memory Corruption", ("wasm",), (787,), ""),
    ("WSTG-WASM-05", "WebAssembly Host Boundary and WASI Misconfigurations", ("wasm",), (), ""),
    ("WSTG-WASM-06", "WebAssembly Resource Exhaustion and Concurrency", ("wasm",), (400,), ""),
]


def _category_of(case_id: str) -> str:
    prefix = case_id.split("-")[1] if "-" in case_id else ""
    return _CATEGORIES.get(prefix, "Other")


class _Case:
    __slots__ = ("id", "name", "surfaces", "cwe", "cap", "category")

    def __init__(self, cid: str, name: str, surfaces: tuple[str, ...],
                 cwe: tuple[int, ...], cap: str) -> None:
        self.id = cid
        self.name = name
        self.surfaces = frozenset(surfaces)
        self.cwe = cwe
        self.cap = cap
        self.category = _category_of(cid)

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "category": self.category,
                "surfaces": sorted(self.surfaces), "cwe": list(self.cwe),
                "cap": self.cap, "active": bool(self.cap and self.cap != "recon")}


CASES: list[_Case] = [_Case(*row) for row in _CASES]
BY_ID: dict[str, _Case] = {c.id: c for c in CASES}


def all_cases() -> list[dict[str, Any]]:
    return [c.as_dict() for c in CASES]


def by_id(case_id: str) -> dict[str, Any] | None:
    c = BY_ID.get((case_id or "").strip().upper())
    return c.as_dict() if c else None


def applicable(surfaces) -> list[_Case]:
    """Cases whose surfaces intersect ``surfaces`` ("generic" always applies)."""
    want = {str(s).strip().lower() for s in (surfaces or []) if str(s).strip()}
    if not want:
        want = {"web"}
    out = []
    for c in CASES:
        if "generic" in c.surfaces or c.surfaces & want:
            out.append(c)
    return out


# Engine finding category -> the WSTG case that best represents it, for tagging.
# One category can map to several cases; the first is the canonical tag.
_CATEGORY_TO_CASE: dict[str, str] = {
    "sql injection": "WSTG-INJT-01",
    "nosql injection": "WSTG-INJT-02",
    "cross-site scripting": "WSTG-CLNT-01",
    "html injection": "WSTG-CLNT-03",
    "path traversal": "WSTG-ATHZ-01",
    "directory traversal": "WSTG-ATHZ-01",
    "api security": "WSTG-APIT-02",
    "broken access control": "WSTG-ATHZ-02",
    "access control": "WSTG-ATHZ-02",
    "idor": "WSTG-ATHZ-04",
    "insecure direct object reference": "WSTG-ATHZ-04",
    "bola": "WSTG-APIT-02",
    "bfla": "WSTG-APIT-04",
    "mass assignment": "WSTG-APIT-07",
    "privilege escalation": "WSTG-ATHZ-03",
    "information disclosure": "WSTG-INFO-05",
    "exposed secret": "WSTG-CONF-03",
    "sensitive file": "WSTG-CONF-03",
    "directory listing": "WSTG-CONF-03",
    "cors": "WSTG-CLNT-07",
    "cors misconfiguration": "WSTG-CLNT-07",
    "open redirect": "WSTG-INJT-24",
    "security headers": "WSTG-CONF-12",
    "security misconfiguration": "WSTG-CONF-02",
    "cookie security": "WSTG-SESS-02",
    "server-side request forgery": "WSTG-INJT-23",
    "ssrf": "WSTG-INJT-23",
    "server-side template injection": "WSTG-INJT-07",
    "command injection": "WSTG-INJT-06",
    "insecure deserialization": "WSTG-INJT-13",
    "verbose errors": "WSTG-ERRH-01",
    "error handling": "WSTG-ERRH-01",
    "user enumeration": "WSTG-IDNT-04",
    "weak cryptography": "WSTG-CRYP-04",
    "session fixation": "WSTG-SESS-03",
    "cross site request forgery": "WSTG-SESS-05",
    "csrf": "WSTG-SESS-05",
    "clickjacking": "WSTG-CLNT-08",
    "jwt": "WSTG-SESS-10",
}

# Reverse: which finding categories (incl. the scorer's access-control family)
# exercise which case, so running a validator counts as "testing" that case.
_CAP_FALLBACK_CASES: dict[str, list[str]] = {}
for _cid, _case in BY_ID.items():
    _CAP_FALLBACK_CASES.setdefault(_case.cap, []).append(_cid)


def tag_for_category(category: str) -> dict[str, Any] | None:
    """Map an engine finding category to its WSTG ID + CWE, for finding tags."""
    c = (category or "").strip().lower()
    cid = _CATEGORY_TO_CASE.get(c)
    if not cid:
        # Access-control free text ("Broken Access Control (BOLA)", "IDOR on ...")
        for key, mapped in _CATEGORY_TO_CASE.items():
            if key in c:
                cid = mapped
                break
    if not cid:
        return None
    case = BY_ID.get(cid)
    if not case:
        return None
    return {"wstg": case.id, "wstg_name": case.name, "cwe": list(case.cwe)}


def retrieval_block(surfaces, *, limit: int = 44) -> str:
    """Compact, grounded list of the actively-testable applicable cases.

    Fed to the agent so it works the methodology instead of guessing. Every case
    with an automatable capability is listed (browser- and OAST-driven cases
    included, now that those capabilities exist), grouped by category; capless
    manual/recon cases are omitted.
    """
    # Every case with an automatable capability, including the browser- and
    # OAST-driven ones (those caps now exist), so the brain works the full
    # client-side and blind-class methodology; only capless/recon cases are left
    # out (no automated path to drive).
    cases = [c for c in applicable(surfaces)
             if c.cap and c.cap not in ("recon",)]
    by_cat: dict[str, list[_Case]] = {}
    for c in cases[:limit]:
        by_cat.setdefault(c.category, []).append(c)
    lines: list[str] = []
    for cat, items in by_cat.items():
        names = ", ".join(f"{c.id} {c.name}" for c in items)
        lines.append(f"- {cat}: {names}")
    return "\n".join(lines)


def coverage(surfaces, exercised_caps=None, tested_ids=None,
             found_categories=None) -> dict[str, Any]:
    """Score the applicable WSTG cases, mirroring :func:`recon.checklist.coverage`.

    * ``exercised_caps`` — capability names the agent actually ran this
      assessment (e.g. ``{"http_get", "sqli_validate"}``). A case whose ``cap``
      was exercised counts as ``covered``.
    * ``tested_ids`` — WSTG IDs explicitly marked tested (optional, wins over caps).
    * ``found_categories`` — categories of findings produced; a case tagged by
      one of them is ``covered`` even if the cap set is coarse.

    Status per applicable case:
      covered  — exercised (cap ran, or a finding maps to it, or id in tested_ids)
      blocked  — needs a capability from a later phase (browser / OAST)
      manual   — no automated capability (human analysis)
      partial  — automatable but not exercised this run
    """
    exercised = {str(x).strip().lower() for x in (exercised_caps or []) if str(x).strip()}
    tested = {str(x).strip().upper() for x in (tested_ids or []) if str(x).strip()}
    found_cases = set()
    for cat in (found_categories or []):
        tag = tag_for_category(cat)
        if tag:
            found_cases.add(tag["wstg"])

    cases = applicable(surfaces)
    items: list[dict[str, Any]] = []
    counts = {"covered": 0, "partial": 0, "blocked": 0, "manual": 0}
    for c in cases:
        reason = ""
        if c.id in tested or c.id in found_cases:
            status = "covered"  # a finding or an explicit mark proves it was tested
        elif c.cap and c.cap in exercised and c.cap in _DEDICATED_CAPS:
            status = "covered"  # a dedicated validator/recon action ran
        elif c.cap in _CAP_ALIASES and exercised & _CAP_ALIASES[c.cap]:
            status = "covered"  # a real browser/OAST capability resolved this case
        elif c.cap in _SPECIALIZED_CAPS:
            status, reason = "blocked", _BLOCKED_WHY[c.cap]
        elif not c.cap:
            status, reason = "manual", "human analysis / OSINT"
        elif c.cap == "recon":
            status, reason = "manual", "recon phase"
        elif c.cap in exercised:
            # Generic primitive (http_get) touched the surface but did not
            # individually confirm this case.
            status, reason = "partial", "surface exercised; case not individually confirmed"
        else:
            status, reason = "partial", "automatable, not exercised this run"
        counts[status] += 1
        items.append({"id": c.id, "name": c.name, "category": c.category,
                      "surfaces": sorted(c.surfaces), "cwe": list(c.cwe),
                      "status": status, "reason": reason})
    total = len(cases)
    tested_n = counts["covered"]
    automatable = counts["covered"] + counts["partial"]
    return {
        "items": items,
        "counts": counts,
        "total": total,
        "applicable": total,
        "covered_pct": round(100 * tested_n / total) if total else 0,
        # Of the cases the agent *could* automate, how many it actually ran.
        "automatable": automatable,
        "automatable_pct": round(100 * counts["covered"] / automatable) if automatable else 0,
        "source": WSTG_SOURCE,
    }
