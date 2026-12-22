"""Dynamic injection probing: SSTI, SSRF, and GraphQL abuse.

Three high-impact classes that the existing probes don't cover (the engine
already does blind OOB SSRF via interactsh, reflected XSS, SQLi and traversal):

* **SSTI** — server-side template injection. Inject an arithmetic polyglot in
  the syntax of each major template engine (``{{a*b}}``, ``${a*b}``, ``<%= a*b
  %>``, ``@(a*b)`` …) with *distinctive* operands, then confirm only when the
  **product** comes back while the literal expression does not — i.e. the engine
  evaluated it. Reflection of the raw payload is XSS surface, not SSTI.
* **SSRF** — server-side request forgery, the response/metadata side (the blind
  OOB side already exists). Classify URL-bearing parameters, aim them at cloud
  metadata / loopback / ``file://`` targets, and confirm on a cloud-credential
  or ``/etc/passwd`` signature in the reply (or an out-of-band callback).
* **GraphQL** — introspection left on (full schema disclosure), field
  "did you mean" suggestions (schema leak with introspection off), and alias
  batching (resource-amplification surface).

Pure and deterministic: payload generation, endpoint/param classification and
the detection oracles live here; the engine injects the HTTP. Findings carry the
WSTG/CWE grounding and feed the normal DAST candidate gate (real endpoints).
"""

from __future__ import annotations

import re
from typing import Any

__all__ = [
    # SSTI
    "SSTI_SYNTAXES", "make_ssti_probes", "detect_ssti",
    # SSRF
    "classify_url_param", "SSRF_INTERNAL_TARGETS", "ssrf_probe_targets",
    "SSRF_SIGNATURES", "detect_ssrf_response", "decide_ssrf",
    # GraphQL
    "is_graphql_endpoint", "minimal_graphql_probe", "introspection_query",
    "detect_graphql_response", "detect_introspection",
    "field_suggestion_probe", "detect_field_suggestion", "alias_batch_query",
    # synthesis
    "synthesize_finding",
]


def _name_tokens(name: str) -> set[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    raw = [t.lower() for t in re.split(r"[^A-Za-z0-9]+", s) if t]
    toks = set(raw)
    toks.add("".join(raw))
    return toks


# ════════════════════════════════════════════════════════════════ SSTI
# (prefix, suffix, engine family) — the arithmetic expression goes between.
SSTI_SYNTAXES: list[tuple[str, str, str]] = [
    ("{{", "}}", "Jinja2 / Twig / Nunjucks"),
    ("${", "}", "Freemarker / JSP-EL / Smarty"),
    ("#{", "}", "Ruby ERB-interp / Spring SpEL / Thymeleaf"),
    ("<%= ", " %>", "ERB / EJS"),
    ("@(", ")", "Razor"),
    ("*{", "}", "Thymeleaf"),
    ("${{", "}}", "Jinja2 wrapper / Spring"),
    ("{", "}", "Tornado / brace-format"),
]


def make_ssti_probes(a: int = 191, b: int = 193) -> list[dict]:
    """One probe per template syntax. Operands are distinctive so the product is
    unlikely to appear by chance; the caller may randomize ``a``/``b`` per run."""
    expr = f"{a}*{b}"
    marker = str(a * b)
    out = []
    for pre, suf, engine in SSTI_SYNTAXES:
        out.append({"payload": f"{pre}{expr}{suf}", "expr": expr,
                    "marker": marker, "engine": engine})
    return out


def detect_ssti(probe: dict, body: str, baseline_body: str = "") -> dict:
    """Confirmed only when the product is present (and absent at baseline) while
    the literal expression is not — proof the template engine evaluated it."""
    body = body or ""
    marker, payload, expr = probe["marker"], probe["payload"], probe["expr"]
    if marker in body and marker not in (baseline_body or "") \
            and payload not in body and expr not in body:
        return {"verdict": "confirmed", "engine": probe["engine"],
                "evidence": f"Template expression {payload} was evaluated to {marker} in the response."}
    if payload in body or expr in body:
        return {"verdict": "reflected", "engine": probe["engine"],
                "evidence": f"Payload {payload} reflected unevaluated (XSS surface, not SSTI)."}
    return {"verdict": "none", "engine": probe["engine"], "evidence": ""}


# ════════════════════════════════════════════════════════════════ SSRF
_URL_PARAM_TOKENS = {
    "url", "uri", "link", "href", "src", "source", "dest", "destination",
    "redirect", "return", "returnurl", "returnto", "next", "continue", "callback",
    "cb", "webhook", "hook", "fetch", "load", "loadurl", "proxy", "feed", "rss",
    "img", "image", "imageurl", "avatar", "photo", "file", "fileurl", "path",
    "site", "website", "domain", "host", "target", "out", "data", "dataurl",
    "download", "upload", "remote", "endpoint", "document", "page", "open",
    "view", "share", "preview", "resource", "uri2", "u",
}


def classify_url_param(name: str) -> bool:
    """True when the parameter name suggests it carries a URL / host / path."""
    return bool(_name_tokens(name) & _URL_PARAM_TOKENS)


SSRF_INTERNAL_TARGETS: list[dict] = [
    {"label": "aws-imds", "value": "http://169.254.169.254/latest/meta-data/", "provider": "aws"},
    {"label": "aws-imds-iam", "value": "http://169.254.169.254/latest/meta-data/iam/security-credentials/", "provider": "aws"},
    {"label": "gcp-metadata", "value": "http://metadata.google.internal/computeMetadata/v1/", "provider": "gcp"},
    {"label": "loopback", "value": "http://127.0.0.1/", "provider": "internal"},
    {"label": "file-passwd", "value": "file:///etc/passwd", "provider": "file"},
]


def ssrf_probe_targets(canary: str | None = None) -> list[dict]:
    """Internal/metadata probe URLs, with an out-of-band canary first if given."""
    out: list[dict] = []
    if canary:
        out.append({"label": "oob-canary", "value": canary, "provider": "oob"})
    out.extend(dict(t) for t in SSRF_INTERNAL_TARGETS)
    return out


SSRF_SIGNATURES: list[tuple[str, re.Pattern]] = [
    ("aws", re.compile(r"(?i)(ami-id|instance-id|instance-type|ami-launch-index|"
                       r"iam/security-credentials|AccessKeyId|SecretAccessKey|public-keys/)")),
    ("gcp", re.compile(r"(?i)(computeMetadata|metadata\.google\.internal|/project/project-id|"
                       r"service-accounts/default)")),
    ("azure", re.compile(r"(?i)(Metadata/instance|\"vmId\"|\"subscriptionId\"|azure.*instance)")),
    ("file", re.compile(r"root:[^:]*:0:0:")),
]


def detect_ssrf_response(body: str) -> dict:
    """Does the body carry a cloud-metadata or local-file signature?"""
    body = body or ""
    for provider, rx in SSRF_SIGNATURES:
        m = rx.search(body)
        if m:
            return {"matched": True, "provider": provider, "signature": m.group(0)[:80]}
    return {"matched": False, "provider": "", "signature": ""}


def decide_ssrf(probe_resp: dict | None, *, canary_hit: bool = False,
                baseline_resp: dict | None = None) -> dict:
    """Confirm SSRF by an out-of-band callback, or by a metadata/file signature
    that is present in the probe reply but not at baseline."""
    if canary_hit:
        return {"verdict": "confirmed", "provider": "oob",
                "evidence": "The server fetched the injected out-of-band URL (blind SSRF confirmed by callback)."}
    sig = detect_ssrf_response((probe_resp or {}).get("sample", ""))
    if sig["matched"]:
        base = detect_ssrf_response((baseline_resp or {}).get("sample", "")) if baseline_resp else {"matched": False}
        if not base["matched"]:
            return {"verdict": "confirmed", "provider": sig["provider"],
                    "evidence": f"The injected internal URL returned a {sig['provider']} signature: '{sig['signature']}'."}
    return {"verdict": "inconclusive", "provider": "", "evidence": ""}


# ════════════════════════════════════════════════════════════════ GraphQL
_GQL_PATH_RX = re.compile(r"(?i)/(graphql|graphiql|gql|api/graphql|v\d+/graphql|query)(?:/|$|\?)")


def is_graphql_endpoint(url: str, body: str | None = None) -> bool:
    if _GQL_PATH_RX.search(url or ""):
        return True
    if body and re.search(r'(?i)"(query|mutation)"\s*:', body):
        return True
    return False


def minimal_graphql_probe() -> str:
    return '{"query":"{__typename}"}'


def introspection_query() -> str:
    return ('{"query":"query IntrospectionQuery { __schema { queryType { name } '
            'types { name kind } } }"}')


def detect_graphql_response(body: str) -> bool:
    """Heuristic: a GraphQL JSON envelope (data/errors with locations)."""
    body = body or ""
    if '"data"' in body and ("__typename" in body or '"__schema"' in body):
        return True
    return '"errors"' in body and '"locations"' in body


def detect_introspection(body: str) -> dict:
    body = body or ""
    if '"__schema"' in body and ('"types"' in body or '"queryType"' in body):
        return {"enabled": True, "types": body.count('"name"'),
                "evidence": "GraphQL introspection (__schema) is enabled and returns the full type system."}
    return {"enabled": False, "types": 0, "evidence": ""}


def field_suggestion_probe() -> str:
    return '{"query":"{ __typenam }"}'  # deliberate typo on __typename


_SUGGEST_RX = re.compile(r'(?i)did you mean\s+"?[\w$]+')


def detect_field_suggestion(body: str) -> dict:
    m = _SUGGEST_RX.search(body or "")
    return {"enabled": bool(m), "evidence": m.group(0) if m else ""}


def alias_batch_query(field: str = "__typename", count: int = 100) -> str:
    """An aliased batch — many copies of one field in a single query — used to
    probe for missing query-cost / rate limiting (resource amplification)."""
    aliases = " ".join(f"a{i}: {field}" for i in range(max(1, count)))
    return '{"query":"{ %s }"}' % aliases


# ════════════════════════════════════════════════════════════════ synthesis
_KIND: dict[str, tuple[str, str, str, str]] = {
    # kind: (category, base_severity, wstg, cwe)
    "SSTI": ("Server-side template injection", "critical", "WSTG-INPV-18", "CWE-1336"),
    "SSRF": ("Server-side request forgery", "high", "WSTG-INPV-19", "CWE-918"),
    "GraphQL introspection": ("GraphQL introspection enabled", "medium", "WSTG-APIT-01", "CWE-200"),
    "GraphQL field suggestion": ("GraphQL field-suggestion disclosure", "low", "WSTG-APIT-01", "CWE-200"),
    "GraphQL batching": ("GraphQL alias batching / no query-cost limit", "medium", "WSTG-APIT-01", "CWE-770"),
}

_REMEDIATION = {
    "SSTI": "Never pass user input into a template as code; render data through context variables with auto-escaping.",
    "SSRF": "Validate outbound URLs against an allow-list, resolve and block link-local/loopback/private ranges, and drop redirects; disable unused URL schemes.",
    "GraphQL introspection": "Disable introspection in production and return a generic error for __schema queries.",
    "GraphQL field suggestion": "Disable field suggestions in production so invalid queries do not leak the schema.",
    "GraphQL batching": "Enforce query-cost analysis, depth and alias limits, and per-client rate limiting.",
}


def synthesize_finding(kind: str, url: str, method: str = "GET", *,
                       param: str | None = None, payload: str | None = None,
                       engine: str | None = None, verdict: dict | None = None,
                       evidence: str = "") -> dict:
    category, base_sev, wstg, cwe = _KIND.get(kind, (kind, "medium", "", ""))
    verdict = verdict or {}
    confirmed = verdict.get("verdict") == "confirmed"
    ev = evidence or verdict.get("evidence", "")

    sev = base_sev
    if kind == "SSRF" and verdict.get("provider") in ("aws", "gcp", "azure"):
        sev = "critical"  # reaching cloud metadata = credential theft

    if kind == "SSTI":
        title = f"Server-side template injection ({engine or 'unknown engine'}) via '{param}' on {url}"
        steps = [
            f"Send {method.upper()} {url} with {param}={payload}.",
            f"Observe the arithmetic was evaluated server-side ({ev}).",
            "Escalate the template expression to read server-side context or achieve RCE per the engine.",
        ]
        req_ev = f"{method.upper()} {url} with {param}={payload}"
    elif kind == "SSRF":
        title = f"Server-side request forgery via '{param}' on {url}"
        steps = [
            f"Send {method.upper()} {url} with {param} set to an attacker-chosen internal URL.",
            f"Observe the server fetched it: {ev}",
            "Pivot to cloud metadata, internal services or file:// as the environment allows.",
        ]
        req_ev = f"{method.upper()} {url} with {param}={payload}"
    else:  # GraphQL family
        title = f"{category} at {url}"
        steps = [
            f"POST a GraphQL query to {url}.",
            f"Observe: {ev}",
        ]
        req_ev = f"POST {url} (GraphQL)"

    return {
        "category": category,
        "title": title[:180],
        "url": url, "endpoint": url, "method": str(method).upper(),
        "parameter": param or "",
        "severity": sev,
        "confidence": "confirmed" if confirmed else "needs-validation",
        "validation_method": f"dynamic injection probe: {kind.lower()}",
        "evidence": ev,
        "request_evidence": req_ev,
        "response_evidence": "",
        "reproduction_steps": steps,
        "description": f"{category}: user-controlled input reached a dangerous sink and the server acted on it.",
        "remediation": _REMEDIATION.get(kind, "Validate and constrain untrusted input before it reaches the sink."),
        "source": "injection",
        "kind": kind,
        "engine": engine or "",
        "wstg": wstg, "cwe": cwe,
    }
