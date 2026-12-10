"""Tests for the professional report + per-category exports/ZIP (PROMPTs 04/05).

Run:  python t_exports.py   (offline)
"""
import copy
import io
import zipfile

from t_findings import BASE as _BASE
from recon import exports, findings, report


def _results():
    r = copy.deepcopy(_BASE)
    r["assessment"] = findings.build(r)
    r["checklist"] = {"counts": {"covered": 7, "partial": 2, "manual": 3, "total": 94},
                      "items": [{"id": 1, "phase": "Recon", "task": "t", "type": "auto",
                                 "status": "covered", "evidence": "e"}]}
    r["started"] = "2026-12-10 10:00:00"
    r["finished"] = "2026-12-10 10:03:00"
    r["duration"] = 180
    r["resolution"] = {"ips": ["93.184.216.34"]}
    return r


def test_html_report():
    h = report.build_html_report(_results())
    for must in ["Executive summary", "Findings (", "@media print", "sevtag sev-critical",
                 "Environment file exposed", "CVE-2021-41773", "posture"]:
        assert must in h, must
    # redaction holds — no raw AWS key material in the document
    assert "AKIA" not in h
    print("html report: exec summary + evidence findings + print CSS + severity tags OK")


def test_markdown_report():
    m = report.build_markdown_report(_results())
    assert "## Executive summary" in m and "## Findings" in m
    assert "[CRITICAL] Environment file exposed" in m
    assert "## Methodology coverage" in m
    assert "AKIA" not in m
    print("markdown report: sections + evidence findings + methodology OK")


def test_bundle_and_manifest():
    r = _results()
    names = zipfile.ZipFile(io.BytesIO(exports.bundle(r))).namelist()
    for p in ["report.html", "report.md", "results.json",
              "findings/findings.csv", "findings/findings.json",
              "inventory/asset.csv", "inventory/subdomain.csv", "inventory/endpoint.csv",
              "methodology/checklist.csv"]:
        assert p in names, (p, names)
    man = exports.manifest(r)
    assert any(x["path"] == "report.html" and x["bytes"] > 0 for x in man)
    fc = exports.findings_csv(r)
    assert fc.splitlines()[0].startswith("Severity,Confidence,Status")
    assert len(fc.splitlines()) - 1 == r["assessment"]["total"], "one CSV row per finding"
    cc = exports.checklist_csv(r)
    assert cc.splitlines()[0].startswith("#,Phase,Task")
    print(f"bundle: {len(names)} files {names}")


def test_empty_scan_bundle():
    # a bare results dict still yields a valid bundle (report + results.json)
    names = zipfile.ZipFile(io.BytesIO(exports.bundle({"target": "x"}))).namelist()
    assert "report.html" in names and "results.json" in names
    # no assessment -> no findings/ entries
    assert not any(p.startswith("findings/") for p in names), names
    print(f"empty scan: valid bundle, no findings/ ({len(names)} files)")


if __name__ == "__main__":
    print("report + exports tests:")
    test_html_report()
    test_markdown_report()
    test_bundle_and_manifest()
    test_empty_scan_bundle()
    print("ALL PASSED")
