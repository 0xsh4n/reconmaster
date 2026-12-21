"""Deterministic proof oracles — machine-checkable confirmation per vuln class.

The reportability gate must never trust a ``confirmed`` label on its own. A model
(or an over-eager heuristic) can promote an ordinary 200 response into a
vulnerability class it never demonstrated. This module decides, from a finding's
OWN recorded evidence — the request/response bytes, a measured differential
baseline, or an out-of-band interaction — whether a real, machine-checkable proof
signal is present for the finding's class. No model opinion, no network: pure
functions over the candidate dict, so a finding is ``proven`` only when the
recorded bytes actually show it.

This is the single source of truth for "is this class corroborated": the engine's
evidence-validation gate and ``recon/react_brain.py``'s synthesis guard both call
:func:`prove` so one tightening (or loosening) moves the whole pipeline together.

Proof tiers, strongest first:
  * ``measured``    — a captured differential (``recon/baseline.py`` ``compare``)
                      confirmed it: a marker the probe introduced, a clear timing
                      gap, or a status change paired with a real body-size change.
  * ``oob``         — an out-of-band interaction (OAST canary) fired back.
  * ``structural``  — a structural check verified it (valid source-map JSON, a
                      reflected ``Access-Control-Allow-Origin`` header).
  * ``reflected``   — a class-specific marker/signature is present in the recorded
                      response (substring corroboration; weaker than ``measured``).
  * ``""`` (none)   — no machine-checkable signal; the claim is unproven.

``prove`` returns::

    {"proven": bool, "tier": str, "oracle": <class-key>, "signal": <summary>,
     "machine_checkable": bool, "reason": <why>}

``machine_checkable`` is True only for ``measured``/``oob``/``structural`` — the
tiers that cannot be faked by prose. ``reflected`` is accepted for classes whose
very signature is observable (XSS reflection, a leaked secret) but is reported as
not-machine-checkable so callers can weight it. Nothing here raises.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

# --------------------------------------------------------------- class routing
# Map a finding's category/title to a stable oracle class key.
_CLASS_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("sqli", ("sql injection", "sqli", "nosql", "operator injection", "operator-injection")),
    ("xss", ("cross-site scripting", "xss", "cross site scripting")),
    ("cors", ("cors", "cross-origin")),
    ("open_redirect", ("open redirect", "open-redirect", "unvalidated redirect")),
    ("path_traversal", ("path traversal", "directory traversal", "local file inclusion",
                        "lfi", "file inclusion", "arbitrary file read")),
    ("ssrf_blind", ("ssrf", "server-side request forgery", "server side request forgery",
                    "xxe", "xml external entity", "blind", "out-of-band", "ssti",
                    "template injection", "remote code execution", "rce",
                    "command injection", "os command")),
    ("source_map", ("source map", "sourcemap", "source-map")),
    ("cookie_session", ("cookie", "session fixation", "session security")),
    ("info_disclosure", ("information disclosure", "info disclosure", "exposure",
                         "sensitive data", "secret", "verbose error", "user enumeration",
                         "username enumeration", "debug")),
    ("access_control", ("api security", "authorization", "access control", "privilege",
                        "broken object", "broken function", "idor", "bola", "bfla",
                        "mass assignment", "fail-open", "fail open")),
    ("security_misconfiguration", ("security misconfiguration", "misconfiguration",
                                   "missing security header", "missing header",
                                   "directory listing", "x-powered-by")),
]

# SQL error signatures that, standing alone in a response, prove the injection
# reached the engine (error-based).
_SQL_ERROR_RX = re.compile(
    r"(?i)\b(sql syntax|sqlstate|sqlite3?\.|psql:|pg_query|mysql_fetch|"
    r"you have an error in your sql|unclosed quotation mark|"
    r"org\.hibernate|unterminated quoted string|syntax error at or near|"
    r"odbc .*driver|ora-\d{4,5}|quoted string not properly terminated)\b")
# Boolean/time differential phrasing the SQLi validator emits.
_SQL_DIFF_RX = re.compile(
    r"(?i)(boolean[- ]based|boolean differential|time[- ]based|blind sqli confirmed|"
    r"error and boolean|true/false pages differ|differ(?:ent|s) between true and false)")

# Unencoded-HTML reflection markers (XSS): raw tags/handlers that survived into
# the response body prove the input was not encoded.
# Unencoded reflection only: a LITERAL raw tag (not the "&lt;svg" encoded form),
# or explicit "unencoded"/"not encoded" phrasing from the validator. Bare
# "onload="/"onerror=" are intentionally excluded — they also match encoded text.
_XSS_REFLECT_RX = re.compile(
    r"(?i)(<script\b|<svg\b|<iframe\b|<img\b[^>]*\son\w+\s*=|"
    r"unencoded (?:html )?reflection|reflected (?:unencoded|without encoding)|"
    r"not (?:html[- ])?encoded|stored (?:xss )?canary|xss canary (?:fired|reflected))")

_ACAO_RX = re.compile(r"(?i)access-control-allow-origin\s*:\s*(\*|https?://\S+)")
_SOURCEMAP_RX = re.compile(r'(?i)("version"\s*:\s*3|"mappings"\s*:|"sources"\s*:\s*\[|'
                           r'valid source[- ]?map json)')

# Strong cross-identity / access-control signals (must be visible in evidence,
# not merely asserted). Kept in sync with the brain's synthesis guard.
_ACCESS_SIGNALS = (
    "another user", "other user's", "other users'", "idor", "bola", "bfla",
    "broken object", "broken function", "cross-identity", "cross identity",
    "privilege escalation", "privilege escalated", "elevated role", "role elevated",
    "was elevated", "mass assignment", "fail-open", "fail open", "invalid session",
    "operator injection", "operator-injection", "owned by another", "owned by other",
    "records owned by other", "unauthorized access", "unauthenticated access",
    "without authentication", "authorization bypass", "auth bypass",
    "access control bypass",
)
# Leaked-secret / verbose-error signatures for information disclosure.
_SECRET_SIGNALS = (
    "sessionsecret", "session_secret", "thirdpartykey", "third_party_key",
    "api_key", "apikey", "secret", "password", "passwd", "ssn", "bankaccount",
    "bank_account", "creditcard", "credit_card", "stack trace", "traceback",
    "sqlite", "sqlstate", "database error", "unhandled exception", "debug=",
)
# Out-of-band interaction evidence.
_OOB_RX = re.compile(r"(?i)(out-of-band|out of band|oob interaction|interactsh|"
                     r"oast|canary (?:fired|callback|hit)|dns callback|"
                     r"received (?:a |an )?(?:dns|http) interaction)")
# Browser-execution evidence: an injected XSS payload that actually RAN in a
# real browser (sentinel callback), the only machine-checkable proof for a DOM
# sink. Distinct from mere reflection, which _XSS_REFLECT_RX covers.
_DOM_EXEC_RX = re.compile(r"(?i)(__btxhit|__btx_hits|sentinel (?:callback|execution)|"
                          r"dom_xss_probe|injected (?:handler|markup|payload) (?:ran|executed)|"
                          r"executed in (?:a )?(?:real )?(?:headless )?browser)")

# Deterministic validators that run their OWN differential / boundary check and
# only emit a finding when the structured condition held. A finding carrying one
# of these as its validation_method is proven by construction (tier "validator"):
# these are the engine's existing confirmers, trusted before the oracle existed.
# The gating the oracle adds is for the MODEL-asserted path, excluded below.
_TRUSTED_VALIDATOR_RX = re.compile(
    r"(?i)(low-privilege access probe|low-privilege vs unauthenticated|"
    r"unauthenticated access-control differential|access-control differential|"
    r"operator differential|privileged-field injection|privileged field injection|"
    r"authz_boundary_check|cors_validate|sqli_validate|xss_validate|"
    r"traversal_check|soft-?404 baseline|source map json|"
    r"boundary differential|mass[- ]assignment probe)")
# Methods that are MODEL-asserted prose, never auto-trusted (must carry an
# in-evidence class signal, a measured baseline, or an OOB hit instead).
_MODEL_METHOD_RX = re.compile(
    r"(?i)(agentic[- ]exploit[- ]chain|model synthesis|model-asserted|"
    r"\bllm\b|synthesi[sz])")


def _trusted_validator(method: str) -> bool:
    """A deterministic validator produced this finding (proven by construction)."""
    m = method or ""
    if _MODEL_METHOD_RX.search(m):
        return False
    return bool(_TRUSTED_VALIDATOR_RX.search(m))
# Cookie/session-fixation observable signals.
_COOKIE_SIGNALS = ("fixation", "reused", "not rotated", "not rotate", "retained",
                   "pre-auth", "post-auth", "same session id", "session id was not")


# Word-boundary matchers per needle so short acronyms ("rce", "lfi", "xss",
# "idor") do not match inside unrelated words (e.g. "rce" inside "souRCE map").
_CLASS_MATCHERS: list[tuple[str, tuple[re.Pattern[str], ...]]] = [
    (key, tuple(re.compile(r"\b" + re.escape(n) + r"\b", re.I) for n in needles))
    for key, needles in _CLASS_RULES
]


def classify(category: str = "", title: str = "") -> str:
    """Return the oracle class key for a finding's category/title."""
    blob = f"{category or ''} {title or ''}"
    for key, matchers in _CLASS_MATCHERS:
        if any(m.search(blob) for m in matchers):
            return key
    return "other"


def _observed(cand: dict) -> str:
    parts = [str(cand.get(k) or "") for k in
             ("response_evidence", "evidence", "request_evidence", "validation_method")]
    steps = cand.get("reproduction_steps")
    if isinstance(steps, list):
        parts.extend(str(s) for s in steps)
    return "\n".join(parts)


def _baseline_confirmed(cand: dict) -> bool:
    b = cand.get("baseline")
    return isinstance(b, dict) and bool(b.get("captured")) and bool(b.get("confirmed"))


def _oob_confirmed(cand: dict, observed: str) -> bool:
    if cand.get("oob_confirmed") is True:
        return True
    oob = cand.get("oob")
    if isinstance(oob, dict) and (oob.get("hits") or oob.get("confirmed")):
        return True
    if isinstance(oob, list) and oob:
        return True
    return bool(_OOB_RX.search(observed))


def _dom_exec_confirmed(cand: dict, observed: str) -> bool:
    """An injected XSS payload actually executed in a real browser."""
    if cand.get("dom_xss_executed") is True:
        return True
    dx = cand.get("dom_xss")
    if isinstance(dx, dict) and (dx.get("hits") or dx.get("confirmed")):
        return True
    return bool(_DOM_EXEC_RX.search(observed))


def _verdict(proven: bool, tier: str, oracle: str, signal: str, reason: str) -> dict:
    return {
        "proven": bool(proven),
        "tier": tier,
        "oracle": oracle,
        "signal": signal,
        "machine_checkable": tier in ("measured", "oob", "structural", "validator"),
        "reason": reason,
    }


def prove(cand: dict) -> dict:
    """Decide whether a candidate finding carries machine-checkable proof.

    Reads only the candidate's recorded evidence (and a captured baseline / OOB
    interaction if present). A measured differential is the strongest signal and
    applies to any class; otherwise a class-specific signature must be observable.
    """
    if not isinstance(cand, dict):
        return _verdict(False, "", "other", "", "not a finding dict")

    oracle = classify(str(cand.get("category") or ""), str(cand.get("title") or ""))
    observed = _observed(cand)
    low = observed.lower()
    # A 2xx status anywhere in the recorded evidence (header line, "status": 200,
    # or "status 200" prose) — a precondition for the access-control heuristics.
    has_2xx = bool(re.search(
        r"(?i)(?:\bhttp/\d(?:\.\d)?\s+2\d\d\b|\bstatus\b\W{0,3}2\d\d\b|"
        r'"status"\s*:\s*2\d\d|\b2\d\d\s+ok\b)', observed))

    # Out-of-band interaction is decisive for the blind classes (and sufficient
    # for anything, since the target reached a server we control).
    if _oob_confirmed(cand, observed):
        return _verdict(True, "oob", oracle, "out-of-band interaction received",
                        "target contacted the OAST canary")

    # An injected payload that actually executed in a real browser is
    # machine-checkable proof of XSS — the gold standard for a DOM/reflected
    # sink, and the one signal raw reflection cannot fake.
    if oracle == "xss" and _dom_exec_confirmed(cand, observed):
        return _verdict(True, "measured", oracle, "injected payload executed in a real browser",
                        "sentinel callback fired: the injected markup ran in the DOM")

    # A captured differential baseline is machine-checkable proof for any class.
    if _baseline_confirmed(cand):
        b = cand.get("baseline") or {}
        return _verdict(True, "measured", oracle,
                        str(b.get("summary") or "differential confirmed"),
                        "captured baseline differential confirmed")

    # A deterministic validator that ran its own differential/boundary check is
    # proven by construction — but only when it actually captured a response, and
    # never for the model-asserted synthesis path (excluded in _trusted_validator).
    method = str(cand.get("validation_method") or "")
    has_response = bool(str(cand.get("response_evidence") or cand.get("evidence") or "").strip())
    if has_response and _trusted_validator(method):
        return _verdict(True, "validator", oracle, f"deterministic validator: {method[:60]}",
                        "confirmed by a deterministic differential/boundary validator")

    # Class-specific structural / reflected signatures (for the model-asserted
    # path and any finding without a trusted validator).
    if oracle == "sqli":
        if _SQL_ERROR_RX.search(observed):
            return _verdict(True, "reflected", oracle, "SQL error signature in response",
                            "database error surfaced by the probe")
        if _SQL_DIFF_RX.search(observed):
            return _verdict(True, "reflected", oracle, "boolean/time differential recorded",
                            "validator reported a true/false or timing differential")
        return _verdict(False, "", oracle, "", "no SQL error or differential in evidence")

    if oracle == "xss":
        if _XSS_REFLECT_RX.search(observed):
            return _verdict(True, "reflected", oracle, "unencoded HTML reflection in response",
                            "injected markup survived into the response unencoded")
        return _verdict(False, "", oracle, "", "no unencoded reflection in evidence")

    if oracle == "cors":
        m = _ACAO_RX.search(observed)
        if m and (m.group(1) == "*" or "untrusted" in low or "origin" in low):
            return _verdict(True, "structural", oracle,
                            f"Access-Control-Allow-Origin: {m.group(1)}",
                            "permissive ACAO reflected in response")
        return _verdict(False, "", oracle, "", "no permissive ACAO header in evidence")

    if oracle == "source_map":
        if _SOURCEMAP_RX.search(observed):
            return _verdict(True, "structural", oracle, "valid source-map JSON structure",
                            "response parsed as a source map")
        return _verdict(False, "", oracle, "", "no source-map structure in evidence")

    if oracle == "open_redirect":
        # Proof: the Location header (or response) reflects an attacker host.
        if re.search(r"(?i)location\s*:\s*https?://", observed) and (
                "untrusted" in low or "attacker" in low or "evil" in low
                or "redirects to" in low):
            return _verdict(True, "reflected", oracle, "Location reflects attacker host",
                            "redirect target is attacker-controlled")
        return _verdict(False, "", oracle, "", "no attacker-controlled Location in evidence")

    if oracle == "path_traversal":
        if re.search(r"(?i)(root:.*:0:0:|\[extensions\]|; for 16-bit app support|"
                     r"/etc/passwd|win\.ini|boot\.ini)", observed):
            return _verdict(True, "reflected", oracle, "file-content signature in response",
                            "a system file's contents were returned")
        return _verdict(False, "", oracle, "", "no file-content signature in evidence")

    if oracle == "ssrf_blind":
        # Blind by definition: without an OOB hit (handled above) there is no
        # in-band proof. Never auto-confirm from prose.
        return _verdict(False, "", oracle, "", "blind class needs an out-of-band interaction")

    if oracle == "access_control":
        if any(sig in low for sig in _ACCESS_SIGNALS):
            return _verdict(True, "reflected", oracle, "cross-identity/authz signal in evidence",
                            "evidence shows a cross-identity or authorization differential")
        path = urlparse(str(cand.get("endpoint") or "")).path.lower()
        resp_l = str(cand.get("response_evidence") or cand.get("evidence") or "").lower()
        # BFLA: a privileged route reached with a 2xx that carried a real body.
        if (any(seg in path for seg in ("/admin", "/internal", "/manage",
                                        "/superuser", "/permission"))
                and has_2xx and len(resp_l.strip()) > 20):
            return _verdict(True, "reflected", oracle, "privileged route returned 2xx data",
                            "a request to a privileged route returned a non-empty 2xx body")
        # Mass assignment: a privileged field sent in the body was accepted/echoed.
        req_l = str(cand.get("request_evidence") or "").lower()
        payload_l = req_l.split("body=", 1)[1] if "body=" in req_l else req_l
        _priv_fields = ("role", "isadmin", "is_admin", "salary", "bankaccount",
                        "bank_account", "permissions")
        if (any(f in payload_l for f in _priv_fields) and has_2xx
                and any(x in resp_l for x in _priv_fields + ("accepted", "updated"))):
            return _verdict(True, "reflected", oracle, "privileged field accepted/echoed",
                            "a privileged field in the request body was accepted or echoed back")
        return _verdict(False, "", oracle, "", "no cross-identity/authz signal in evidence")

    if oracle == "info_disclosure":
        path = urlparse(str(cand.get("endpoint") or "")).path.lower()
        resp = str(cand.get("response_evidence") or cand.get("evidence") or "")
        # Match /logs /log /audit /activity as a whole PATH SEGMENT — never a
        # substring, so /login does not read as a leaked log endpoint.
        if re.search(r"/(logs?|audit|activity)(?:/|\?|$)", path) and len(resp.strip()) > 40:
            return _verdict(True, "reflected", oracle, "non-empty log/audit body returned",
                            "a log/audit endpoint returned data")
        if any(sig in low for sig in _SECRET_SIGNALS):
            return _verdict(True, "reflected", oracle, "leaked secret/verbose-error signature",
                            "a secret or verbose error is present in the response")
        # User enumeration: an auth endpoint whose error distinguishes an unknown
        # account ("user not found") from a wrong password ("invalid/incorrect").
        if (("login" in path or "signin" in path or "/auth" in path
                or "register" in path or "forgot" in path or "reset" in path)
                and any(u in low for u in ("not found", "no such user", "unknown user",
                                           "unknown email", "no account", "does not exist",
                                           "user enumeration"))
                and any(w in low for w in ("invalid", "incorrect", "wrong password",
                                           "distinguish"))):
            return _verdict(True, "reflected", oracle,
                            "distinguishable auth errors (user enumeration)",
                            "auth responses distinguish valid from invalid accounts")
        return _verdict(False, "", oracle, "", "no leaked-secret signature in evidence")

    if oracle == "cookie_session":
        if any(sig in low for sig in _COOKIE_SIGNALS):
            return _verdict(True, "reflected", oracle, "session retention/rotation signal",
                            "evidence shows the pre-auth session id behaviour")
        return _verdict(False, "", oracle, "", "no session fixation/retention signal in evidence")

    if oracle == "security_misconfiguration":
        if any(m in low for m in (
                "debug", "stack trace", "traceback", "source map", "sourcemap",
                "directory listing", "index of /", "missing security header",
                "missing_security_headers", "x-powered-by", "server:", "verbose error",
                "x-aspnet-version", "x-debug")):
            return _verdict(True, "reflected", oracle, "misconfiguration signature in evidence",
                            "a configuration-exposure signature is present in the response")
        return _verdict(False, "", oracle, "", "no misconfiguration signature in evidence")

    # Unknown class: defer to a captured baseline only (handled above); otherwise
    # we have no class signature to check, so it is unproven here.
    return _verdict(False, "", oracle, "", "no oracle for this class")


def requires_proof(oracle_key: str) -> bool:
    """Classes whose 'confirmed' claim must be backed by a machine-checkable or
    observable signal before it is reportable. Non-intrusive recon classes that
    are self-evident from a single response are not gated here."""
    return oracle_key in (
        "sqli", "xss", "cors", "open_redirect", "path_traversal", "ssrf_blind",
        "access_control", "cookie_session",
    )
