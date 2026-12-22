"""Business-logic / stateful abuse testing.

The bugs scanners never find are the ones that need to understand *intent*:
paying a negative price, redeeming a one-time coupon twice, racing a withdrawal
into a double-spend, mass-assigning ``isAdmin=true`` onto a profile update, or
reaching a checkout step without paying. None of these are a "bad character in a
parameter" — they are the application doing exactly what it was told, because it
trusted the client with a decision it should have enforced on the server.

This is the pure, deterministic core for the engine's ``bizlogic`` capability.
The engine injects real HTTP (an authenticated session + concurrency); here are
the parts that can be unit-tested offline:

* **classify** a parameter (price / quantity / status / role / flag / owner /
  coupon) and a step (state-changing? idempotency-sensitive?);
* **generate** the abuse: tamper values per class, mass-assignment field
  injections, and flow mutations (skip / reorder / replay a step);
* **decide**, from baseline-vs-mutated response summaries, whether the app
  accepted the abuse — parameter tampering, mass assignment, missing
  idempotency, a race double-spend, or a skipped-prerequisite workflow bypass;
* **synthesize** the finding (category "Business logic flaw", WSTG-BUSL / CWE).

Response summaries are reused from :mod:`recon.authz_idor` (status + body
sample + length), so a "success vs rejected vs reflected" judgement is shared
and consistent across the two authorization/logic engines.
"""

from __future__ import annotations

import re
from typing import Any

# Response summaries ({status, sample, length}) are produced by the engine via
# recon.authz_idor.summarize; the judgements below operate on that shared shape.

__all__ = [
    "classify_param", "is_state_changing", "idempotency_sensitive",
    "tamper_values", "MASS_ASSIGN_FIELDS", "mass_assignment_payloads",
    "benign_body", "plan_param_tampering",
    "skip_step", "reorder_steps", "replay_step",
    "is_success", "is_rejected", "reflects",
    "decide_tampering", "decide_mass_assignment", "decide_replay",
    "decide_race", "decide_sequence", "synthesize_finding",
]

# ── parameter classification ────────────────────────────────────────────────
# Token sets, matched against the name split on separators AND camelCase, so
# "totalAmount" -> {total, amount} (price) while "discount" -> {discount}
# (coupon) and never collides with the "count" substring.
_TOKENS = [
    ("role",     {"admin", "isadmin", "role", "privilege", "staff", "isstaff",
                  "superuser", "issuperuser", "usertype", "accesslevel", "acl",
                  "permission", "perms", "scope", "group"}),
    ("price",    {"price", "amount", "total", "subtotal", "cost", "fee", "fees",
                  "balance", "charge", "sum", "value", "payment"}),
    ("quantity", {"qty", "quantity", "count", "items", "item", "units", "unit", "num"}),
    ("coupon",   {"coupon", "promo", "voucher", "discount", "giftcard", "redeem", "code"}),
    ("flag",     {"verified", "enabled", "active", "isactive", "approved",
                  "confirmed", "paid", "ispaid", "premium", "vip", "trusted",
                  "emailverified"}),
    ("status",   {"status", "state", "stage", "phase", "step"}),
    ("owner",    {"userid", "owner", "accountid", "customerid", "uid", "id", "profileid"}),
]


def _name_tokens(name: str) -> set[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    raw = [t.lower() for t in re.split(r"[^A-Za-z0-9]+", s) if t]
    toks = set(raw)
    toks.add("".join(raw))            # joined form, e.g. is_admin -> isadmin
    return toks


def classify_param(name: str) -> str | None:
    n = (name or "").strip()
    if not n:
        return None
    toks = _name_tokens(n)
    for cat, keys in _TOKENS:
        if toks & keys:
            return cat
    return None


_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_IDEMPOTENCY_RX = re.compile(
    r"(?i)(checkout|\bpay\b|payment|redeem|apply|transfer|withdraw|deposit|purchase|"
    r"order|confirm|submit|vote|claim|cancel|refund|coupon|giftcard|gift_card|"
    r"subscribe|upgrade|like|follow|invite|book|reserve)")


def is_state_changing(method: str) -> bool:
    return str(method or "GET").upper() in _STATE_CHANGING


def idempotency_sensitive(url: str, action: str = "") -> bool:
    return bool(_IDEMPOTENCY_RX.search(f"{url} {action}"))


# ── abuse generators ────────────────────────────────────────────────────────
def tamper_values(category: str) -> list[tuple[str, str]]:
    """Abusive values to try for a parameter class: (label, value)."""
    if category == "price":
        return [("negative", "-1"), ("zero", "0"), ("one_cent", "0.01")]
    if category == "quantity":
        return [("negative", "-1"), ("zero", "0"), ("huge", "999999"), ("fractional", "1.5")]
    if category == "status":
        return [("approved", "approved"), ("completed", "completed"), ("paid", "paid")]
    if category == "role":
        return [("admin", "admin"), ("superuser", "superuser")]
    if category == "flag":
        return [("true", "true"), ("one", "1")]
    if category == "owner":
        return [("other", "1"), ("zero", "0")]
    return []


MASS_ASSIGN_FIELDS: list[tuple[str, Any]] = [
    ("isAdmin", True), ("is_admin", True), ("admin", True), ("role", "admin"),
    ("is_staff", True), ("is_superuser", True), ("verified", True),
    ("email_verified", True), ("is_active", True), ("approved", True),
    ("balance", 999999), ("credit", 999999), ("price", 0), ("discount", 100),
    ("status", "approved"),
]


def mass_assignment_payloads(base_body: dict | None) -> list[tuple[str, dict]]:
    """For each privileged field not already present, a body with it injected."""
    base = dict(base_body or {})
    lower = {str(k).lower() for k in base}
    out: list[tuple[str, dict]] = []
    for field, value in MASS_ASSIGN_FIELDS:
        if field.lower() in lower:
            continue
        body = dict(base)
        body[field] = value
        out.append((f"{field}={value}", body))
    return out


def benign_body(params: list[str]) -> dict[str, Any]:
    """A plausible baseline request body from parameter names."""
    body: dict[str, Any] = {}
    for p in params or []:
        pl = str(p).lower()
        if "email" in pl:
            body[p] = "tester@example.com"
        elif "password" in pl or "passwd" in pl:
            body[p] = "Passw0rd!2026"
        elif classify_param(p) in ("price", "quantity") or pl.endswith("id") or pl == "id":
            body[p] = "1"
        elif classify_param(p) == "flag":
            body[p] = "false"
        else:
            body[p] = "test"
    return body


def plan_param_tampering(endpoint: dict) -> list[dict]:
    """Enumerate tamper checks for a state-changing endpoint: one per (param,value)."""
    out: list[dict] = []
    if not is_state_changing(endpoint.get("method", "GET")):
        return out
    for p in endpoint.get("params") or []:
        cat = classify_param(p)
        if not cat:
            continue
        for label, value in tamper_values(cat):
            out.append({"param": p, "category": cat, "label": label, "value": value})
    return out


# ── flow (sequence) mutations ───────────────────────────────────────────────
def skip_step(flow: list[dict], index: int) -> list[dict]:
    """The flow with step ``index`` (a prerequisite) removed."""
    return [s for i, s in enumerate(flow or []) if i != index]


def reorder_steps(flow: list[dict], i: int, j: int) -> list[dict]:
    out = list(flow or [])
    if 0 <= i < len(out) and 0 <= j < len(out):
        out[i], out[j] = out[j], out[i]
    return out


def replay_step(flow: list[dict], index: int) -> list[dict]:
    """The flow with step ``index`` duplicated immediately (replay once)."""
    out = list(flow or [])
    if 0 <= index < len(out):
        out.insert(index + 1, out[index])
    return out


# ── response judgements ─────────────────────────────────────────────────────
_SUCCESS_STATUS = {200, 201, 202, 204}
_REJECT_STATUS = {400, 401, 403, 409, 422, 429, 402}
_REJECT_RX = re.compile(r"(?i)(error|invalid|denied|forbidden|not allowed|cannot|"
                        r"already (?:used|redeemed|applied|claimed)|must |required|"
                        r"unauthor|rejected|failed|out of stock|too many)")


def is_rejected(resp: dict | None) -> bool:
    if not resp:
        return False
    if resp.get("status") in _REJECT_STATUS:
        return True
    return bool(_REJECT_RX.search(resp.get("sample") or ""))


def is_success(resp: dict | None) -> bool:
    if not resp:
        return False
    return resp.get("status") in _SUCCESS_STATUS and not is_rejected(resp)


def reflects(resp: dict | None, value: Any) -> bool:
    if not resp or value is None:
        return False
    v = str(value).strip().lower()
    if len(v) < 1:
        return False
    return v in (resp.get("sample") or "").lower()


def _verdict(v: str, reason: str, **extra) -> dict:
    out = {"verdict": v, "reason": reason}
    out.update(extra)
    return out


def decide_tampering(baseline: dict | None, tampered: dict | None, *,
                     category: str, label: str, value: Any) -> dict:
    """Did the app accept an abusive value for this parameter?"""
    if not is_success(baseline):
        return _verdict("inconclusive", "Baseline request did not succeed, so tampering is untestable.")
    if is_rejected(tampered):
        return _verdict("protected", f"Abusive value '{value}' ({label}) was rejected.")
    if is_success(tampered):
        if reflects(tampered, value):
            return _verdict("confirmed", f"Abusive {category} value '{value}' was accepted and echoed in the response.")
        return _verdict("probable", f"Abusive {category} value '{value}' was accepted (HTTP success); confirm the business impact.")
    return _verdict("inconclusive", f"Tampered response was ambiguous (HTTP {tampered.get('status') if tampered else 'n/a'}).")


def decide_mass_assignment(baseline: dict | None, injected: dict | None, *,
                           field: str, value: Any) -> dict:
    """Mass assignment is only flagged when the privileged field is reflected
    back (took effect) — acceptance alone is too noisy."""
    if not is_success(injected):
        return _verdict("protected", f"Injected field '{field}' was not accepted.")
    if reflects(injected, value) and reflects(injected, field):
        return _verdict("confirmed", f"Privileged field '{field}={value}' was accepted and reflected — mass assignment.")
    return _verdict("not_observed", f"Field '{field}' accepted but not reflected; impact unconfirmed.")


def decide_replay(first: dict | None, second: dict | None) -> dict:
    """A once-only action replayed: both succeeding means no idempotency guard."""
    if not is_success(first):
        return _verdict("inconclusive", "First attempt did not succeed.")
    if is_rejected(second):
        return _verdict("protected", "Replay was rejected (action is enforced once).")
    if is_success(second):
        return _verdict("confirmed", "A once-only action succeeded twice — missing idempotency / replay protection.")
    return _verdict("inconclusive", "Replay response was ambiguous.")


def decide_race(results: list[dict] | None) -> dict:
    """N concurrent copies of a single-use action: more than one success is a
    race / double-spend."""
    results = results or []
    wins = sum(1 for r in results if is_success(r))
    if wins > 1:
        return _verdict("confirmed", f"{wins}/{len(results)} concurrent requests succeeded — race condition (double-spend).", wins=wins)
    if wins == 1:
        return _verdict("protected", "Only one of the concurrent requests succeeded.", wins=wins)
    return _verdict("inconclusive", "No concurrent request succeeded.", wins=wins)


def decide_sequence(dependent_after_skip: dict | None, *,
                    baseline_dependent: dict | None = None) -> dict:
    """Reaching a dependent step after skipping its prerequisite."""
    if is_success(dependent_after_skip):
        return _verdict("confirmed", "A dependent step succeeded after its prerequisite was skipped — broken workflow sequence.")
    if is_rejected(dependent_after_skip):
        return _verdict("protected", "The dependent step enforced its prerequisite.")
    return _verdict("inconclusive", "The dependent step's response was ambiguous.")


# ── finding synthesis ───────────────────────────────────────────────────────
_SUBTYPE = {
    # subtype: (wstg, cwe, base_severity)
    "Parameter tampering":        ("WSTG-BUSL-01", "CWE-472", "high"),
    "Mass assignment":            ("WSTG-BUSL-01", "CWE-915", "high"),
    "Missing idempotency (replay)": ("WSTG-BUSL-06", "CWE-837", "medium"),
    "Race condition":             ("WSTG-BUSL-04", "CWE-362", "high"),
    "Broken workflow sequence":   ("WSTG-BUSL-06", "CWE-841", "high"),
}

_REMEDIATION = {
    "Parameter tampering": "Validate and recompute security-relevant values (price, quantity, status) on the server; never trust client-supplied amounts.",
    "Mass assignment": "Bind only an explicit allow-list of fields; never map the whole request body onto the model.",
    "Missing idempotency (replay)": "Enforce single-use with a server-side idempotency key or a consumed-token check inside a transaction.",
    "Race condition": "Serialize the critical section with a lock, a unique constraint, or an atomic conditional update.",
    "Broken workflow sequence": "Enforce workflow state server-side; verify each prerequisite step completed before the next.",
}


def _severity(subtype: str, category: str | None, value: Any = None) -> str:
    base = _SUBTYPE.get(subtype, ("", "", "medium"))[2]
    if subtype == "Parameter tampering":
        if category == "role":
            return "critical"
        if category in ("price", "quantity", "status", "flag", "owner"):
            return "high"
        return "medium"
    if subtype == "Mass assignment":
        fl = str(value or "").lower()
        if any(t in fl for t in ("admin", "staff", "superuser", "role")):
            return "critical"
        return "high"
    if subtype == "Missing idempotency (replay)":
        return "high" if category in ("coupon", "price") else "medium"
    return base


def synthesize_finding(subtype: str, url: str, method: str, verdict: dict, *,
                       param: str | None = None, category: str | None = None,
                       label: str | None = None, value: Any = None) -> dict:
    wstg, cwe, _ = _SUBTYPE.get(subtype, ("", "", "medium"))
    confirmed = verdict.get("verdict") == "confirmed"
    # For mass assignment the *field* (e.g. isAdmin) signals privilege, not just
    # the value — feed both into the severity heuristic.
    sev_value = f"{param} {value}" if subtype == "Mass assignment" else value
    sev = _severity(subtype, category, sev_value)
    what = f" parameter '{param}'" if param else ""
    title = f"{subtype}{(' — ' + category) if category else ''} on {method.upper()} {url}"
    steps = [
        f"Authenticate and send a baseline {method.upper()} {url}.",
        (f"Resend it with {param}={value} (abusive {category} value)." if subtype == "Parameter tampering"
         else f"Resend it with the mutation for this check ({label or subtype})."),
        f"Observe the server accepts it — {verdict.get('reason', '')}",
    ]
    return {
        "category": "Business logic flaw",
        "title": title[:180],
        "url": url, "endpoint": url, "method": str(method).upper(),
        "parameter": param or "",
        "severity": sev,
        "confidence": "confirmed" if confirmed else "needs-validation",
        "validation_method": f"business-logic differential: {subtype.lower()}",
        "evidence": verdict.get("reason", ""),
        "request_evidence": f"{str(method).upper()} {url}{(' with ' + param + '=' + str(value)) if (param and value is not None) else ''}",
        "response_evidence": "",
        "reproduction_steps": steps,
        "description": (f"{subtype}: the application trusted a client-controlled decision"
                        f"{what} and did not enforce the rule server-side."),
        "remediation": _REMEDIATION.get(subtype, "Enforce the business rule server-side; never trust the client."),
        "source": "bizlogic",
        "subtype": subtype,
        "wstg": wstg, "cwe": cwe,
    }
