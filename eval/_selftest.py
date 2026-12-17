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
]


def _check(label: str, got, want) -> bool:
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}: got {got!r}, want {want!r}")
    return ok


def main() -> int:
    ok = True
    sc = scorer.score_target("fixture", GROUND_TRUTH, FINDINGS)

    ok &= _check("planted", sc["planted"], 5)
    # found: sqli, info, headers, (idor? no finding) -> 3 ; missed: idor + b-missed = 2
    ok &= _check("found", sc["found"], 3)
    ok &= _check("proven", sc["proven"], 2)              # sqli + headers
    ok &= _check("missed", sc["missed"], 2)              # idor, b-missed
    ok &= _check("false_positives", sc["false_positives"], 1)  # phantom sqli only
    ok &= _check("reachable_planted", sc["reachable_planted"], 4)
    ok &= _check("reachable_proven", sc["reachable_proven"], 2)
    ok &= _check("fp_rate", sc["fp_rate"], round(1 / (1 + 2), 3))

    bug_status = {b["id"]: b["status"] for b in sc["bugs"]}
    ok &= _check("b-sqli status", bug_status["b-sqli"], "proven")
    ok &= _check("b-info status", bug_status["b-info"], "found")
    ok &= _check("b-headers status", bug_status["b-headers"], "proven")
    ok &= _check("b-idor status", bug_status["b-idor"], "missed")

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

    print()
    print("SELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
