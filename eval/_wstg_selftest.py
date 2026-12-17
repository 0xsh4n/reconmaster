"""Offline self-test for the WSTG knowledge base — no network, no engine.

    python -m eval._wstg_selftest
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from recon import wstg  # noqa: E402


def _check(label: str, got, want) -> bool:
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}: got {got!r}, want {want!r}")
    return ok


def _truthy(label: str, got) -> bool:
    ok = bool(got)
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}: {got!r}")
    return ok


def main() -> int:
    ok = True

    # KB integrity
    ok &= _truthy("case count >= 120", len(wstg.CASES) >= 120)
    ok &= _check("ids unique", len(wstg.BY_ID), len(wstg.CASES))
    ok &= _check("INJT-01 is SQLi cwe 89",
                 (wstg.by_id("WSTG-INJT-01") or {}).get("cwe"), [89])
    ok &= _check("lower-case id lookup works",
                 (wstg.by_id("wstg-athz-04") or {}).get("id"), "WSTG-ATHZ-04")

    # Applicability by surface
    api_ids = {c.id for c in wstg.applicable(["api"])}
    ok &= _truthy("api surface includes APIT-02 BOLA", "WSTG-APIT-02" in api_ids)
    ok &= _truthy("api surface includes INJT-01 SQLi", "WSTG-INJT-01" in api_ids)
    ok &= _check("api surface excludes a client-only case (CLNT-09)",
                 "WSTG-CLNT-09" in api_ids, False)
    web_ids = {c.id for c in wstg.applicable(["web"])}
    ok &= _truthy("web surface includes CLNT-01 XSS", "WSTG-CLNT-01" in web_ids)

    # Finding -> WSTG/CWE tags (incl. the scorer's access-control free text)
    ok &= _check("api security -> APIT-02",
                 (wstg.tag_for_category("api security") or {}).get("wstg"), "WSTG-APIT-02")
    ok &= _check("sql injection -> INJT-01 cwe",
                 (wstg.tag_for_category("SQL injection") or {}).get("cwe"), [89])
    ok &= _truthy("free-text 'Broken Access Control (BOLA)' maps",
                  wstg.tag_for_category("Broken Access Control (BOLA)"))
    ok &= _check("recon category 'ports' has no tag",
                 wstg.tag_for_category("ports"), None)

    # Retrieval: actively-testable only, no later-phase (browser) cases
    block = wstg.retrieval_block(["web"])
    ok &= _truthy("retrieval mentions INJT-01", "WSTG-INJT-01" in block)
    ok &= _check("retrieval omits browser-only CLNT-02",
                 "WSTG-CLNT-02" in block, False)

    # Coverage math
    cov = wstg.coverage(["api"],
                        exercised_caps=["http_get", "discover_api_routes"],
                        found_categories=["api security"])
    counts = cov["counts"]
    ok &= _check("coverage counts sum to applicable total",
                 sum(counts.values()), cov["total"])
    ok &= _truthy("some cases covered", counts["covered"] > 0)
    ok &= _truthy("some cases blocked (OAST later-phase)", counts["blocked"] > 0)
    status_by_id = {i["id"]: i["status"] for i in cov["items"]}
    ok &= _check("APIT-02 covered via finding tag", status_by_id.get("WSTG-APIT-02"), "covered")
    ok &= _check("APIT-01 covered via discover_api_routes", status_by_id.get("WSTG-APIT-01"), "covered")
    # Honest coverage: http_get ran but BFLA has no finding -> partial, not covered.
    ok &= _check("APIT-04 BFLA partial (http_get only, no finding)",
                 status_by_id.get("WSTG-APIT-04"), "partial")
    ok &= _check("INJT-23 SSRF blocked (needs OAST)", status_by_id.get("WSTG-INJT-23"), "blocked")

    # found_categories alone credits a case even without the matching cap
    cov2 = wstg.coverage(["api"], exercised_caps=[], found_categories=["api security"])
    s2 = {i["id"]: i["status"] for i in cov2["items"]}
    ok &= _check("found category alone covers APIT-02", s2.get("WSTG-APIT-02"), "covered")

    print()
    print("WSTG SELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
