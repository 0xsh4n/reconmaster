"""Offline self-test for the scorer — no Docker, no model, no engine import.

Feeds a synthetic findings fixture through the scorer and asserts the
found/proven/false-positive math and the regression diff. This is the cheap,
instant proof that the scoring + gate logic is correct, independent of a live
lab run.

    python -m eval._selftest
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval import scorer  # noqa: E402

# A ground-truth list with one bug of each matching flavour.
GROUND_TRUTH = {
    "surface": "api",
    "bugs": [
        {"id": "b-sqli", "name": "SQLi", "category": "SQL injection",
         "endpoint_match": ["search", "q="], "baseline_expected": True},
        {"id": "b-info", "name": "Debug dump", "category": "Information disclosure",
         "endpoint_match": ["_debug"], "baseline_expected": True},
        {"id": "b-headers", "name": "Missing headers", "category": "Security headers",
         "endpoint_match": [], "baseline_expected": True},
        {"id": "b-idor", "name": "IDOR", "category": "API security",
         "endpoint_match": ["users/v1"], "baseline_expected": False},
        # Access-control bugs declared under the "API security" umbrella — the
        # synthesis model credits them with its own free-text label.
        {"id": "b-bola", "name": "BOLA", "category": "API security",
         "endpoint_match": ["api/documents"], "baseline_expected": False},
        {"id": "b-bfla", "name": "BFLA", "category": "API security",
         "endpoint_match": ["api/admin"], "baseline_expected": False},
        {"id": "b-missed", "name": "Unreached", "category": "Cross-site scripting",
         "endpoint_match": ["never"], "baseline_expected": True},
    ],
}

# Engine findings: proven SQLi, found-not-proven info, proven headers (category
# only), an engine-rejected FP, a genuine FP (confirmed vuln claim matching no
# bug), and a recon finding that must NOT count as an FP.
FINDINGS = [
    {"category": "SQL injection", "state": "confirmed",
     "endpoint": "http://t/rest/products/search?q=1", "title": "sqli"},
    {"category": "Information disclosure", "state": "needs_manual_verification",
     "endpoint": "http://t/users/v1/_debug", "title": "dump"},
    {"category": "Security headers", "confidence": "confirmed",
     "endpoint": "http://t/", "title": "no CSP"},
    {"category": "Cross-site scripting", "state": "false_positive",
     "endpoint": "http://t/x", "title": "rejected reflection"},
    {"category": "SQL injection", "state": "confirmed",
     "endpoint": "http://t/other?z=1", "title": "phantom sqli"},
    {"category": "ports", "state": "confirmed", "endpoint": "http://t/", "title": "80 open"},
    # Model free-text access-control labels must credit the "API security" bugs.
    {"category": "IDOR", "state": "confirmed",
     "endpoint": "http://t/users/v1/102", "title": "IDOR on user 102"},
    {"category": "Broken Access Control", "confidence": "confirmed",
     "endpoint": "http://t/api/documents/42", "title": "read another tenant's doc"},
    {"category": "BFLA", "state": "confirmed",
     "endpoint": "http://t/api/admin/role", "title": "non-admin hit admin role"},
    # An access-control claim matching no planted bug is an honest false positive.
    {"category": "BOLA", "state": "confirmed",
     "endpoint": "http://t/api/widgets/9", "title": "phantom bola"},
]


def _check(label: str, got, want) -> bool:
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}: got {got!r}, want {want!r}")
    return ok


def main() -> int:
    ok = True
    sc = scorer.score_target("fixture", GROUND_TRUTH, FINDINGS)

    ok &= _check("planted", sc["planted"], 7)
    # found: sqli, info, headers, idor, bola, bfla -> 6 ; missed: b-missed only
    ok &= _check("found", sc["found"], 6)
    ok &= _check("proven", sc["proven"], 5)              # sqli, headers, idor, bola, bfla
    ok &= _check("missed", sc["missed"], 1)              # b-missed
    ok &= _check("false_positives", sc["false_positives"], 2)  # phantom sqli + phantom bola
    ok &= _check("reachable_planted", sc["reachable_planted"], 4)
    ok &= _check("reachable_proven", sc["reachable_proven"], 2)
    ok &= _check("fp_rate", sc["fp_rate"], round(2 / (2 + 5), 3))

    bug_status = {b["id"]: b["status"] for b in sc["bugs"]}
    ok &= _check("b-sqli status", bug_status["b-sqli"], "proven")
    ok &= _check("b-info status", bug_status["b-info"], "found")
    ok &= _check("b-headers status", bug_status["b-headers"], "proven")
    # The fix: model free-text authz labels now credit the API-security bugs.
    ok &= _check("b-idor status (IDOR label)", bug_status["b-idor"], "proven")
    ok &= _check("b-bola status (Broken Access Control label)", bug_status["b-bola"], "proven")
    ok &= _check("b-bfla status (BFLA label)", bug_status["b-bfla"], "proven")

    # diff: previous run had b-sqli merely 'found' and 0 FPs -> improvement + regression
    prev = scorer.build_scorecard(
        [{**sc, "bugs": [dict(b, status=("found" if b["id"] == "b-sqli" else b["status"]))
                         for b in sc["bugs"]], "false_positives": 0}],
        generated="prev")
    cur = scorer.build_scorecard([sc], generated="cur")
    d = scorer.diff_scorecards(prev, cur)
    imp_bugs = {r["bug"] for r in d["improvements"]}
    reg_bugs = {r["bug"] for r in d["regressions"]}
    ok &= _check("diff improvement includes b-sqli", "b-sqli" in imp_bugs, True)
    ok &= _check("diff regression includes new FP", "(false positives)" in reg_bugs, True)

    ok &= _authority_checks()

    print()
    print("SELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def _authority_checks() -> bool:
    """Authority(host:port) scoping — a neighbour-port / foreign-host finding
    must not credit this target's bug (the Docker-lab cross-port contamination)."""
    ok = True

    # Pure normalizer / on-target predicate.
    ok &= _check("authority_norm url+port", scorer._authority_norm("http://127.0.0.1:8081/x"), "127.0.0.1:8081")
    ok &= _check("authority_norm https default", scorer._authority_norm("https://ex.com/x"), "ex.com:443")
    ok &= _check("authority_norm http default", scorer._authority_norm("http://ex.com/x"), "ex.com:80")
    ok &= _check("authority_norm bare path", scorer._authority_norm("/rest/x"), "")
    ok &= _check("authority_norm schemeless host:port", scorer._authority_norm("127.0.0.1:8082/x"), "127.0.0.1:8082")
    ok &= _check("on_target neighbour port", scorer._on_target("127.0.0.1:8082", "127.0.0.1:8081"), False)
    ok &= _check("on_target exact", scorer._on_target("127.0.0.1:8081", "127.0.0.1:8081"), True)
    ok &= _check("on_target authority-less", scorer._on_target("", "127.0.0.1:8081"), True)
    ok &= _check("on_target host-only same host", scorer._on_target("127.0.0.1", "127.0.0.1:8081"), True)
    ok &= _check("on_target foreign host", scorer._on_target("evil.com:80", "127.0.0.1:8081"), False)

    # The exact contamination: scoring dvwa(:8082), the only finding is one the
    # agent produced on a neighbour port (:8081). Old behaviour falsely credits it.
    gt = {"surface": "web", "bugs": [
        {"id": "b-login", "name": "login SQLi", "category": "SQL injection",
         "endpoint_match": ["rest/user/login"], "baseline_expected": True}]}
    wander = [{"category": "SQL injection", "state": "confirmed",
               "endpoint": "http://127.0.0.1:8081/rest/user/login", "title": "sqli"}]
    old = scorer.score_target("dvwa", gt, wander)                      # no authority = old behaviour
    ok &= _check("contamination WITHOUT authority falsely proves", old["proven"], 1)
    new = scorer.score_target("dvwa", gt, wander, authority="http://127.0.0.1:8082")
    ok &= _check("authority fix: not credited", new["proven"], 0)
    ok &= _check("authority fix: bug missed", new["missed"], 1)
    ok &= _check("authority fix: counted off-target", new["off_target"], 1)
    ok &= _check("authority fix: off-target is NOT a false positive", new["false_positives"], 0)

    # Mixed: on-target (same port) + authority-less path both score; neighbour
    # port + foreign host are excluded. The real bug still proves cleanly.
    gt2 = {"surface": "web", "bugs": [
        {"id": "b-s", "name": "search SQLi", "category": "SQL injection",
         "endpoint_match": ["rest/products/search"], "baseline_expected": True}]}
    mixed = [
        {"category": "SQL injection", "state": "confirmed",
         "endpoint": "http://127.0.0.1:8081/rest/products/search?q=1", "title": "on-target"},
        {"category": "SQL injection", "state": "confirmed",
         "endpoint": "http://127.0.0.1:8082/rest/products/search?q=1", "title": "neighbour port"},
        {"category": "SQL injection", "state": "confirmed",
         "endpoint": "http://evil.com/rest/products/search", "title": "foreign host"},
        {"category": "SQL injection", "state": "confirmed",
         "endpoint": "/rest/products/search?q=2", "title": "path only"},
    ]
    r = scorer.score_target("juice-shop", gt2, mixed, authority="http://127.0.0.1:8081")
    ok &= _check("mixed: bug proven by on-target", r["proven"], 1)
    ok &= _check("mixed: two findings excluded", r["off_target"], 2)
    ok &= _check("mixed: two findings scored", r["findings_scored"], 2)
    ok &= _check("mixed: no false positives", r["false_positives"], 0)
    ok &= _check("mixed: findings_total counts all", r["findings_total"], 4)
    return ok


if __name__ == "__main__":
    raise SystemExit(main())
