"""Offline proof-oracle self-test:  python -m eval._oracle_selftest

Proves recon/oracles.py confirms a class ONLY when a machine-checkable or
observable signal is present, and refuses a bare 200 the model merely labelled.
No network, no model, no Docker.
"""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import oracles  # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def run() -> int:
    # --- classify routing
    check("classify sqli", oracles.classify("SQL injection", "") == "sqli")
    check("classify nosql->sqli", oracles.classify("NoSQL operator injection", "") == "sqli")
    check("classify xss", oracles.classify("Cross-site scripting", "") == "xss")
    check("classify cors", oracles.classify("CORS misconfiguration", "") == "cors")
    check("classify access-control", oracles.classify("Broken object-level authorization (IDOR/BOLA)", "") == "access_control")
    check("classify ssrf blind", oracles.classify("Server-side request forgery", "") == "ssrf_blind")
    check("classify source map", oracles.classify("Source map exposure", "") == "source_map")
    check("classify info disclosure", oracles.classify("Information disclosure", "") == "info_disclosure")
    check("classify unknown->other", oracles.classify("Clickjacking", "") == "other")

    # --- measured baseline is proof for ANY class (strongest tier)
    v = oracles.prove({"category": "SQL injection", "baseline": {
        "captured": True, "confirmed": True, "summary": "status 200→500, len +310B"}})
    check("baseline-confirmed -> measured", v["proven"] and v["tier"] == "measured" and v["machine_checkable"])
    v = oracles.prove({"category": "SQL injection", "baseline": {
        "captured": True, "confirmed": False}})
    check("baseline-not-confirmed does not auto-prove", not v["proven"] or v["tier"] != "measured")

    # --- out-of-band interaction is decisive
    v = oracles.prove({"category": "Server-side request forgery", "oob_confirmed": True})
    check("oob flag -> proven", v["proven"] and v["tier"] == "oob" and v["machine_checkable"])
    v = oracles.prove({"category": "Blind SSRF", "evidence": "Received a DNS interaction from the target"})
    check("oob text -> proven", v["proven"] and v["tier"] == "oob")

    # --- SQLi needs an error or differential, not a bare 200
    v = oracles.prove({"category": "SQL injection",
                       "response_evidence": "HTTP 500 — you have an error in your SQL syntax near ''1"})
    check("sqli error signature -> proven", v["proven"] and v["oracle"] == "sqli")
    v = oracles.prove({"category": "SQL injection",
                       "validation_method": "sqli_validate", "evidence": "boolean-based differential: true/false pages differ"})
    check("sqli boolean differential -> proven", v["proven"])
    v = oracles.prove({"category": "SQL injection",
                       "response_evidence": "HTTP 200 OK {\"results\": []}"})
    check("sqli bare 200 -> NOT proven", not v["proven"])

    # --- XSS needs unencoded reflection
    v = oracles.prove({"category": "Cross-site scripting",
                       "response_evidence": "<html>...<svg onload=alert(1)>...</html>"})
    check("xss unencoded reflection -> proven", v["proven"])
    v = oracles.prove({"category": "Cross-site scripting",
                       "response_evidence": "reflected as &lt;svg onload=alert(1)&gt; (encoded)"})
    check("xss encoded reflection -> NOT proven", not v["proven"])

    # --- CORS needs a permissive ACAO
    v = oracles.prove({"category": "CORS misconfiguration",
                       "response_evidence": "Access-Control-Allow-Origin: *"})
    check("cors wildcard -> proven (structural)", v["proven"] and v["tier"] == "structural")
    v = oracles.prove({"category": "CORS misconfiguration",
                       "response_evidence": "Access-Control-Allow-Origin: https://untrusted.example"})
    check("cors reflected origin -> proven", v["proven"])
    v = oracles.prove({"category": "CORS misconfiguration", "response_evidence": "HTTP 200 OK"})
    check("cors no header -> NOT proven", not v["proven"])

    # --- source map structural
    v = oracles.prove({"category": "Source map exposure",
                       "response_evidence": '{"version":3,"sources":["a.ts"],"mappings":"AAAA"}'})
    check("source map json -> proven", v["proven"] and v["tier"] == "structural")

    # --- access control needs a cross-identity signal
    v = oracles.prove({"category": "API security",
                       "title": "Broken object-level authorization",
                       "evidence": "GET /api/employees/102 with alice's token returned another user's record (IDOR)."})
    check("access-control cross-identity -> proven", v["proven"] and v["oracle"] == "access_control")
    v = oracles.prove({"category": "Broken access control (privilege escalation)",
                       "evidence": "POST /api/admin/role elevated role to SUPER_ADMIN; role was elevated."})
    check("priv-esc elevated role -> proven", v["proven"])
    v = oracles.prove({"category": "API security",
                       "evidence": "GET /api/profile returned HTTP 200 with the user's own data."})
    check("access-control own-data 200 -> NOT proven", not v["proven"])

    # --- info disclosure: secret or log body
    v = oracles.prove({"category": "Information disclosure",
                       "response_evidence": '{"sessionSecret":"secret123","thirdPartyKey":"..."}'})
    check("info-disclosure secret -> proven", v["proven"])
    v = oracles.prove({"category": "Information disclosure", "endpoint": "http://h/api/logs",
                       "response_evidence": "2026-12-18 login alice ok; 2026-12-18 login bob failed; ..."})
    check("info-disclosure log body -> proven", v["proven"])
    # /login must NOT read as a leaked log endpoint ("/log" is a substring of it)
    v = oracles.prove({"category": "Information disclosure", "endpoint": "http://h/api/login",
                       "response_evidence": "HTTP 200 {\"token\":\"...\",\"user\":{\"id\":1}}"})
    check("info-disclosure /login NOT a log leak", not v["proven"])

    # --- blind SSRF without OOB is NEVER proven from prose
    v = oracles.prove({"category": "Server-side request forgery",
                       "evidence": "The url parameter looks like it fetches a remote resource."})
    check("blind ssrf w/o oob -> NOT proven", not v["proven"])

    # --- deterministic validators are proven by construction (tier 'validator')
    v = oracles.prove({"category": "API security", "title": "Broken function-level authorization",
                       "validation_method": "authenticated low-privilege access probe",
                       "response_evidence": "HTTP 200: [{\"id\":101,...},{\"id\":102,...}]",
                       "evidence": "Identity 'alice' (role EMPLOYEE) received HTTP 200 from privileged route /api/admin."})
    check("low-priv access probe -> proven (validator)", v["proven"] and v["tier"] == "validator" and v["machine_checkable"])
    v = oracles.prove({"category": "API security", "title": "NoSQL operator injection",
                       "validation_method": "Mongo-style operator differential",
                       "response_evidence": "HTTP 200: [{\"employeeId\":102},...]",
                       "evidence": "operator returned 6 record(s) owned by other users."})
    check("mongo operator differential -> proven (validator)", v["proven"] and v["tier"] == "validator")
    v = oracles.prove({"category": "API security", "title": "Mass assignment",
                       "validation_method": "privileged-field injection into profile update",
                       "response_evidence": "HTTP 200: {\"salary\":123456,\"bankAccount\":\"RM-CANARY-0001\"}"})
    check("privileged-field injection -> proven (validator)", v["proven"] and v["tier"] == "validator")

    # --- model-asserted path is NOT auto-trusted; needs an in-evidence signal
    v = oracles.prove({"category": "API security", "title": "Broken access control",
                       "validation_method": "agentic-exploit-chain",
                       "response_evidence": "HTTP 200: [{\"id\":1,...}]"})
    check("agentic-exploit-chain w/o signal -> NOT proven", not v["proven"])
    v = oracles.prove({"category": "API security", "title": "Broken object-level authorization",
                       "validation_method": "agentic-exploit-chain",
                       "evidence": "returned records owned by other users (IDOR)."})
    check("agentic-exploit-chain WITH cross-identity signal -> proven", v["proven"])
    v = oracles.prove({"category": "SQL injection", "validation_method": "model synthesis",
                       "response_evidence": "HTTP 200 OK {}"})
    check("model-synthesis sqli w/o error -> NOT proven", not v["proven"])

    # --- requires_proof gating set
    check("sqli requires proof", oracles.requires_proof("sqli"))
    check("access_control requires proof", oracles.requires_proof("access_control"))
    check("info_disclosure not gated", not oracles.requires_proof("info_disclosure"))
    check("source_map not gated", not oracles.requires_proof("source_map"))

    print(f"oracle self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
