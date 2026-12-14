"""Tests for the redesigned white-background consultancy HTML & PDF reports.

Run:  python t_report_pro.py
"""

from __future__ import annotations

import copy

from t_findings import BASE as _BASE
from recon import findings, pdf_report, report


def _rich_results():
    r = copy.deepcopy(_BASE)
    r["project_name"] = "Acme Q4 Security Assessment"
    r["client_org"] = "Acme Corp"
    r["assessment_mode"] = "autonomous"
    r["profile"] = "advanced_authorized"
    r["started"] = "2026-12-14 09:00:00"
    r["finished"] = "2026-12-14 09:12:00"
    r["duration"] = 720
    r["resolution"] = {"ips": ["93.184.216.34"]}
    r["subdomains"] = {
        "subdomains": ["api.example.test", "staging.example.test"],
        "provenance": {"api.example.test": ["crt.sh"], "staging.example.test": ["subfinder"]},
    }
    r["scope"] = {"excluded_assets": ["payments.example.test"]}
    r["tool_runs"] = [
        {"id": 1, "tool": "http_probe", "cmd": "http_probe host=example.test", "status": "done", "duration": 1.2},
        {"id": 2, "tool": "sqli_validate", "cmd": "sqli_validate url=https://example.test/item", "status": "done", "duration": 2.8},
    ]
    r["agent_events"] = [
        {"ts": "09:00:01", "kind": "ANALYSIS", "phase": "planning", "summary": "Target example.test classified as web+API."},
        {"ts": "09:01:05", "kind": "DECISION", "phase": "http_probing", "summary": "Prioritized content & API doc discovery."},
    ]
    r["assessment"] = findings.build(r)
    return r


def test_consultancy_html_structure():
    doc = report.build_html_report(_rich_results())
    # Must be white-background consultancy design, NOT dark dashboard
    assert "--bg: #ffffff" in doc
    assert "#0a0e17" not in doc and "glass" not in doc.lower()
    # Cover page, document control, and all 8 numbered sections
    for section in [
        "Acme Q4 Security Assessment",
        "Acme Corp",
        "0xsh4n",
        "Document Control",
        "1. Executive summary",
        "2. Scope and Methodology",
        "3. Attack-Surface Overview",
        "4. Vulnerability Summary",
        "5. Findings (",
        "6. Informational Observations",
        "7. Remediation Roadmap",
        "8. Appendix",
        "CVSS:4.0/",
        "OWASP Web Security Testing Guide",
    ]:
        assert section in doc, f"Missing expected report section/text: {section}"
    # Secret redaction check
    assert "AKIA" not in doc
    print("consultancy HTML report: white layout + cover + 8 sections + CVSS 4.0 + redaction OK")


def test_pdf_generation():
    pdf_bytes = pdf_report.build_pdf_report(_rich_results())
    assert pdf_bytes.startswith(b"%PDF-1.4"), "Missing %PDF-1.4 header"
    assert b"%%EOF" in pdf_bytes[-32:], "Missing %%EOF trailer"
    assert b"/Type /Page" in pdf_bytes
    assert b"Page 2 of " in pdf_bytes, "Expected multi-page running page numbers"
    assert b"0xsh4n" in pdf_bytes
    assert b"Executive Summary" in pdf_bytes
    assert b"Remediation Roadmap" in pdf_bytes
    assert b"AKIA" not in pdf_bytes
    print(f"consultancy PDF report: valid multi-page PDF ({len(pdf_bytes)} bytes) OK")


if __name__ == "__main__":
    print("professional report tests:")
    test_consultancy_html_structure()
    test_pdf_generation()
    print("ALL PASSED")
