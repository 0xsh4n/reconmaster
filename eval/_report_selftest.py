"""Self-test for the proof-carrying report layer (Phase 7, thrust A).

Offline/deterministic — no model, Docker or engine. Covers:
  * recon.cvss.score_finding — category metric profiles, info->no score,
    severity fallback, vector format (numeric score only asserted when the
    optional `cvss` library is installed);
  * recon.validation — secret REDACTION, the copy-pasteable redacted curl
    replay, the evidence package (baseline / reproduced / gaps / complete) and
    the validation coverage summary.

    python -m eval._report_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import cvss as cvss_mod        # noqa: E402
from recon import validation as v         # noqa: E402

CHECKS = 0
_HAS_CVSS = cvss_mod.CVSS4 is not None


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ============================================================ CVSS scoring
info = cvss_mod.score_finding({"severity": "info", "category": "Information disclosure"})
check(info["score"] is None and info["vector"] == "", "info severity -> no score/vector")
check(info["rating"] == "Informational", "info rating")

sqli = cvss_mod.score_finding({"severity": "high", "category": "SQL injection", "title": "SQLi"})
check(sqli["vector"].startswith("CVSS:4.0/"), "cvss vector tagged 4.0")
check("VC:H" in sqli["vector"], "sqli profile sets VC:H")
check(sqli["version"] == "4.0", "version 4.0")
if _HAS_CVSS:
    check(isinstance(sqli["score"], float), "numeric score when cvss lib present")
    check(bool(sqli["rating"]), "rating present when scored")
else:
    check(sqli["score"] is None, "no numeric score without cvss lib")
    check(sqli["source"] == "category-profile", "falls back to category-profile source")

# Unknown category + critical severity -> critical fallback metric profile.
crit = cvss_mod.score_finding({"severity": "critical", "category": "Weird novel bug", "title": "x"})
check(crit["vector"].startswith("CVSS:4.0/") and "VI:H" in crit["vector"] and "VA:H" in crit["vector"],
      "critical fallback profile is high-impact")

check(cvss_mod.format_vector({"AV": "N"}).startswith("CVSS:4.0/AV:N/"), "format_vector orders metrics")


# ============================================================ redaction
check("REDACTED" in v.redact("Authorization: Bearer abc.def.ghi"), "bearer token redacted")
check("REDACTED" in v.redact("Cookie: session=deadbeef; a=b"), "cookie redacted")
check(v.redact("token=supersecret123").endswith("REDACTED"), "token= value redacted")
check(v.redact("password=hunter2&x=1").split("&")[0].endswith("REDACTED"), "password= value redacted")
check(v.redact("GET /api/users") == "GET /api/users", "non-secret text untouched")


# ============================================================ curl replay
get_f = {"category": "SQL injection", "endpoint": "https://t.example.com/search",
         "method": "GET", "parameter": "q", "request_evidence": "GET ... probe=' OR 1=1--"}
rep = v.build_replay(get_f)
check(rep["curl"].startswith("curl "), "curl command built")
check("q=" in rep["curl"] and "search" in rep["curl"], "replay targets the param on the url")

cors_f = {"category": "CORS misconfiguration", "endpoint": "https://t.example.com/api", "method": "GET"}
check("Origin:" in v.build_replay(cors_f)["curl"], "CORS replay carries an Origin header")

nonhttp = v.build_replay({"category": "exposed service", "asset": "mail.example.com", "method": ""})
check(nonhttp["curl"] == "" and nonhttp["note"], "non-HTTP finding -> no curl, a note instead")

# Replay never leaks a secret from the URL/evidence.
secret_f = {"category": "API security", "endpoint": "https://t.example.com/api?token=LIVE_SECRET",
            "method": "GET", "parameter": "token", "request_evidence": "GET ... probe=LIVE_SECRET"}
check("LIVE_SECRET" not in v.build_replay(secret_f)["curl"], "replay redacts secrets")


# ============================================================ enrich_finding
strong = {"category": "SQL injection", "endpoint": "https://t.example.com/search",
          "method": "GET", "parameter": "q", "confidence": "confirmed",
          "request_evidence": "GET https://t.example.com/search?q=1", "response_evidence": "HTTP 500 SQL syntax error",
          "validation_method": "differential length comparison vs baseline",
          "reproduction_steps": ["send probe", "observe error"]}
v.enrich_finding(strong)
ep = strong["evidence_package"]
check(isinstance(ep, dict), "evidence_package attached")
check(ep["reproduced"] is True, "differential method -> reproduced")
check(ep["request"] and ep["response"], "request + response captured")
check(ep["replay"]["curl"].startswith("curl "), "replay inside package")
check("not_reproduced" not in ep["gaps"] and "no_request_captured" not in ep["gaps"], "no false gaps on a strong finding")

# Non-HTTP finding with no evidence: every gap should surface (no request/
# response synthesized, no automated replay possible).
weak = {"category": "exposed service", "asset": "mail.example.com", "confidence": "needs-validation"}
v.enrich_finding(weak)
wgaps = weak["evidence_package"]["gaps"]
check("no_request_captured" in wgaps, "missing request flagged")
check("no_response_captured" in wgaps, "missing response flagged")
check("not_reproduced" in wgaps, "not-reproduced flagged")
check("no_automated_replay" in wgaps, "no curl for a non-HTTP finding flagged")
check(weak["evidence_package"]["complete"] is False, "incomplete evidence marked")

# Structured baseline (from recon/baseline.py) is preferred over text inference.
based = {"category": "SQL injection", "endpoint": "https://t.example.com/x", "method": "GET",
         "confidence": "confirmed", "request_evidence": "GET x", "response_evidence": "diff",
         "baseline": {"captured": True, "confirmed": True, "summary": "len delta 220", "technique": "boolean"}}
v.enrich_finding(based)
check(based["evidence_package"]["confirmed_by_baseline"] is True, "structured baseline confirms")
check(based["evidence_package"]["baseline"]["captured"] is True, "baseline captured flag carried")

# enrich never raises on junk.
junk = "not a dict"
check(v.enrich_finding(junk) == junk, "enrich tolerates non-dict")


# ============================================================ summary
summary = v.summarize_validation([strong, weak, based], {"sqli_validate": "active_controlled mode"})
check(summary["findings_total"] == 3, "summary counts all findings")
check(summary["confirmed"] == 2, "confirmed = strong + based")   # weak is needs-validation
check(summary["needs_manual"] == 1, "one needs manual")
check(summary["reproduced"] >= 2, "reproduced counted")
check(summary["skipped_count"] == 1 and summary["skipped_checks"][0]["check"] == "sqli_validate",
      "skipped checks surfaced with reason")

print(f"report self-test PASS ({CHECKS} asserts)")
