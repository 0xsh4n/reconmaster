"""Reliable-validation evidence layer for autonomous findings.

The engine's validators already decide *whether* something is a finding. This
module makes every reported finding **trustworthy and reproducible** by attaching
a consistent evidence package, and by summarizing what was and wasn't validated:

* **request / response** — the exact probe that triggered the finding, taken from
  the finding's own evidence fields (method, URL, parameter, payload, status),
  with Authorization/Cookie/token values REDACTED (never leak a secret into a
  report).
* **baseline** — whether the check compared against a control (differential SQLi,
  soft-404, traversal-vs-benign, CORS origin reflection). Findings observed only
  once, with no baseline, are flagged — not silently trusted.
* **reproduced** — derived from the validation method, so an analyst can see at a
  glance which findings repeated the behavior and which still need a manual repeat.
* **replay** — a ready-to-run ``curl`` command (secrets redacted) that re-triggers
  the behavior by hand: the "steps someone can replay manually".

:func:`summarize_validation` then turns a finding list into a coverage summary —
confirmed vs needs-manual, reproduced count, evidence completeness, and which
intrusive checks were skipped and why (e.g. SQLi/XSS/traversal skipped in
``active_controlled`` mode) — so "the scan finished" becomes "here is what was
validated, what was not, and why".

Pure and dependency-light (stdlib only): safe to call from the engine's finding
finalization and the coordinator's aggregation without side effects.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse


# Redact secret-looking values so evidence/replay never carry a live credential.
_SECRET_RX: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r'(?i)(authorization:\s*)(bearer\s+)?[^\s\'"]+'), r'\1\2REDACTED'),
    (re.compile(r'(?i)(cookie:\s*)[^\n]+'), r'\1REDACTED'),
    (re.compile(r'(?i)\b(token|api[_-]?key|access[_-]?token|refresh[_-]?token|'
                r'password|passwd|secret|session|sig|signature)=[^&\s\'"]+'),
     r'\1=REDACTED'),
]

_HTTP_STATUS_RX = re.compile(r'HTTP[/ ]?\s*(\d{3})')
# The engine records SQLi/XSS probes as "... probe=<payload>" with the payload
# last, so capture to end of line (a payload may contain spaces, e.g. SQL).
_PAYLOAD_RX = re.compile(r'(?:probe|payload)=(.+)$')
# Phrases in a validation method / evidence that mean the behavior was compared
# against a baseline or otherwise repeated — i.e. not a single lucky observation.
_REPRO_SIGNALS = (
    "differential", "baseline", "soft-404", "soft404", "absent at baseline",
    "comparison", "compared", "diff", "repeat", "re-test", "retest",
    "two requests", "control request", "origin reflection",
)


def redact(text: Any) -> str:
    """Mask secret-looking header and query values in free text."""
    s = str(text or "")
    for rx, repl in _SECRET_RX:
        s = rx.sub(repl, s)
    return s


def _is_http(url: str) -> bool:
    try:
        p = urlparse(url)
        return p.scheme in ("http", "https") and bool(p.hostname)
    except Exception:
        return False


def _q(s: Any) -> str:
    """Single-quote a value for a POSIX shell, escaping embedded quotes."""
    return "'" + str(s).replace("'", "'\\''") + "'"


def _payload(f: dict) -> str:
    p = f.get("payload") or f.get("probe")
    if p:
        return str(p)
    m = _PAYLOAD_RX.search(str(f.get("request_evidence") or ""))
    return m.group(1).strip() if m else ""


def _status(f: dict) -> int | None:
    for key in ("response_evidence", "evidence"):
        m = _HTTP_STATUS_RX.search(str(f.get(key) or ""))
        if m:
            return int(m.group(1))
    return None


def _is_cors(f: dict) -> bool:
    blob = " ".join(str(f.get(k) or "") for k in
                    ("category", "title", "validation_method", "evidence")).lower()
    if "cors" in blob or "cross-origin" in blob:
        return True
    return "origin:" in " ".join(f.get("reproduction_steps") or []).lower()


def _reproduced(f: dict) -> bool:
    blob = " ".join(str(f.get(k) or "") for k in
                    ("validation_method", "technique", "evidence")).lower()
    if any(sig in blob for sig in _REPRO_SIGNALS):
        return True
    steps = " ".join(f.get("reproduction_steps") or []).lower()
    return "baseline" in steps or "compare" in steps


def build_replay(f: dict) -> dict[str, str]:
    """Build a copy-pasteable ``curl`` that re-triggers the finding by hand.

    Returns ``{"curl": <command or "">, "note": <caveat or "">}``. Secrets are
    redacted; ``-k`` is included because assessments routinely hit self-signed
    hosts. Non-HTTP findings (email/DNS/port) return an empty command and a note.
    """
    url = str(f.get("endpoint") or f.get("url") or f.get("asset") or "").strip()
    if not _is_http(url):
        return {"curl": "", "note": "Non-HTTP finding — follow the reproduction steps manually."}
    method = str(f.get("method") or "GET").upper()
    param = str(f.get("parameter") or "").strip()
    payload = _payload(f)
    headers = (["-H", _q("Origin: https://untrusted.example")] if _is_cors(f) else [])
    parts = ["curl", "-sk", "-i"]
    note = ""
    if param and payload and method == "GET":
        sep = "&" if "?" in url else "?"
        parts += headers + [_q(redact(f"{url}{sep}{param}={payload}"))]
    elif param and payload:
        parts += ["-X", method] + headers + [
            _q(redact(url)), "--data", _q(redact(f"{param}={payload}"))]
    else:
        if method != "GET":
            parts += ["-X", method]
        parts += headers + [_q(redact(url))]
        if param and not payload:
            note = f"Exercise parameter '{param}'; the exact probe was not recorded."
    return {"curl": " ".join(parts), "note": note}


def _baseline_block(f: dict, base: dict | None, reproduced: bool) -> dict:
    """Prefer a captured/structured baseline (from recon/baseline.py) and fall
    back to method-text inference so older findings still get a baseline note."""
    if base:
        return {
            "present": bool(base.get("captured") or base.get("confirmed")),
            "captured": bool(base.get("captured")),
            "confirmed": bool(base.get("confirmed")),
            "summary": str(base.get("summary") or ""),
            "baseline_status": base.get("baseline_status"),
            "probe_status": base.get("probe_status"),
            "length_delta": base.get("length_delta"),
            "marker_introduced": bool(base.get("marker_introduced")),
            "time_delta_ms": base.get("time_delta_ms"),
            "technique": str(base.get("technique") or ""),
            "note": str(base.get("note") or ""),
        }
    return {
        "present": reproduced,
        "captured": False,
        "confirmed": reproduced,
        "summary": "",
        "note": str(f.get("validation_method") or "") if reproduced else "",
    }


def enrich_finding(f: dict) -> dict:
    """Attach a consistent ``evidence_package`` to a finding, in place.

    Never raises on a malformed finding; missing evidence shows up as ``gaps``
    (which is the point — gaps are how validation coverage is made visible).
    A structured ``f["baseline"]`` (from recon/baseline.py) is preferred over
    method-text inference when present.
    """
    if not isinstance(f, dict):
        return f
    url = str(f.get("endpoint") or f.get("url") or f.get("asset") or "")
    method = str(f.get("method") or ("GET" if _is_http(url) else "")).upper()
    request = redact(str(f.get("request_evidence") or "").strip())
    if not request and _is_http(url):
        request = f"{method} {url}".strip()
        if f.get("parameter"):
            request += f" param={f.get('parameter')}"
    response = redact(str(f.get("response_evidence") or f.get("evidence") or "").strip())
    base = f.get("baseline") if isinstance(f.get("baseline"), dict) else None
    reproduced = bool(base and base.get("confirmed")) or _reproduced(f)
    replay = build_replay(f)
    gaps: list[str] = []
    if not request:
        gaps.append("no_request_captured")
    if not response:
        gaps.append("no_response_captured")
    if not reproduced:
        gaps.append("not_reproduced")
    if not replay["curl"]:
        gaps.append("no_automated_replay")
    f["evidence_package"] = {
        "request": request,
        "response": response,
        "status": _status(f),
        "baseline": _baseline_block(f, base, reproduced),
        "reproduced": reproduced,
        "confirmed_by_baseline": bool(base and base.get("confirmed")),
        "replay": replay,
        "gaps": gaps,
        "complete": not gaps,
    }
    return f


def validation_status(f: dict) -> str:
    vs = str(f.get("validation_status") or "").strip()
    if vs:
        return vs
    return "confirmed" if str(f.get("confidence")) == "confirmed" else "needs_manual_verification"


def summarize_validation(findings: list[dict] | None,
                         skipped_reasons: dict[str, str] | None = None) -> dict[str, Any]:
    """Coverage summary: what was validated, what needs manual work, what was skipped."""
    findings = findings or []
    total = len(findings)
    confirmed = sum(1 for f in findings if validation_status(f) == "confirmed")
    reproduced = sum(1 for f in findings
                     if isinstance(f.get("evidence_package"), dict)
                     and f["evidence_package"].get("reproduced"))
    complete = sum(1 for f in findings
                   if isinstance(f.get("evidence_package"), dict)
                   and f["evidence_package"].get("complete"))
    baseline_confirmed = sum(1 for f in findings
                             if isinstance(f.get("evidence_package"), dict)
                             and f["evidence_package"].get("confirmed_by_baseline"))
    baseline_measured = sum(
        1 for f in findings
        if isinstance(f.get("evidence_package"), dict)
        and isinstance(f["evidence_package"].get("baseline"), dict)
        and f["evidence_package"]["baseline"].get("captured"))
    by_category: dict[str, int] = {}
    for f in findings:
        cat = str(f.get("category") or f.get("title") or "other")
        by_category[cat] = by_category.get(cat, 0) + 1
    skipped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for key, reason in (skipped_reasons or {}).items():
        pair = (str(key), str(reason or "skipped"))
        if pair in seen:
            continue
        seen.add(pair)
        skipped.append({"check": pair[0], "reason": pair[1]})
    return {
        "findings_total": total,
        "confirmed": confirmed,
        "needs_manual": total - confirmed,
        "reproduced": reproduced,
        "baseline_confirmed": baseline_confirmed,
        "baseline_measured": baseline_measured,
        "evidence_complete": complete,
        "evidence_incomplete": total - complete,
        "by_category": by_category,
        "skipped_checks": skipped[:200],
        "skipped_count": len(skipped),
    }
