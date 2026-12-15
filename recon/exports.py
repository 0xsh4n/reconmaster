"""Report, evidence, methodology, and assessment-bundle exports."""

from __future__ import annotations

import csv
import io
import json
import zipfile

from . import checklist, pdf_report, report


def findings_csv(results: dict) -> str:
    findings = (results.get("assessment") or {}).get("findings", []) or []
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "Severity", "Confidence", "Status", "Category", "Title", "Asset", "Endpoint",
        "Evidence", "Request", "Response", "Reproduction steps", "Remediation", "CVE",
    ])
    for finding in findings:
        writer.writerow([
            finding.get("severity"), finding.get("confidence"), finding.get("status", ""),
            finding.get("category"), finding.get("title"), finding.get("asset"),
            finding.get("endpoint"), finding.get("evidence"), finding.get("request_evidence"),
            finding.get("response_evidence"), "\n".join(finding.get("reproduction_steps") or []),
            finding.get("remediation"), finding.get("cve") or "",
        ])
    return buf.getvalue()


def checklist_csv(results: dict) -> str:
    coverage = results.get("checklist") or checklist.coverage(results)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Target", "#", "Phase", "Task", "Type", "Status", "Evidence"])
    for item in coverage.get("items", []):
        writer.writerow([item.get("target", ""), item.get("id"), item.get("phase"), item.get("task"),
                         item.get("type"), item.get("status"), item.get("evidence")])
    return buf.getvalue()


def logs_csv(results: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Target", "Time", "Level", "Message"])
    for item in results.get("logs") or results.get("log") or []:
        writer.writerow([item.get("target", ""), item.get("t", item.get("ts", "")),
                         item.get("level", "info"), item.get("msg", item.get("message", ""))])
    return buf.getvalue()


def methodology_csv(results: dict) -> str:
    methodology = results.get("methodology") or {}
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Step", "Module", "Yield rate", "Hits", "Runs", "Notes"])
    for item in methodology.get("playbook") or []:
        writer.writerow([item.get("step"), item.get("module"), item.get("yield_rate"),
                         item.get("hits"), item.get("runs"), item.get("note")])
    return buf.getvalue()


def collect(results: dict) -> list[tuple[str, str, bytes]]:
    """Return named artifacts for the assessment ZIP bundle."""
    items: list[tuple[str, str, bytes]] = []

    def add(path: str, text: str, mime: str = "text/plain") -> None:
        if text and text.strip():
            items.append((path, mime, text.encode("utf-8")))

    add("report.html", report.build_html_report(results), "text/html")
    pdf_bytes = pdf_report.build_pdf_report(results)
    if pdf_bytes:
        items.append(("report.pdf", "application/pdf", pdf_bytes))
    add("report.md", report.build_markdown_report(results), "text/markdown")
    add("assessment.json", json.dumps(results, indent=2, default=str), "application/json")

    assessment = results.get("assessment") or {}
    if assessment.get("findings"):
        add("findings/findings.csv", findings_csv(results), "text/csv")
        add("findings/findings.json", json.dumps(assessment, indent=2, default=str), "application/json")
    if results.get("logs") or results.get("log"):
        add("activity/logs.csv", logs_csv(results), "text/csv")
    if results.get("attack_graph"):
        add("graph/attack-surface.json", json.dumps(results["attack_graph"], indent=2), "application/json")
    if results.get("methodology"):
        add("methodology/playbook.csv", methodology_csv(results), "text/csv")
        add("methodology/playbook.json", json.dumps(results["methodology"], indent=2), "application/json")
        if results.get("checklist"):
            add("methodology/checklist.csv", checklist_csv(results), "text/csv")
    return items


def manifest(results: dict) -> list[dict]:
    return [{"path": path, "mime": mime, "bytes": len(data)}
            for path, mime, data in collect(results)]


def bundle(results: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, _mime, data in collect(results):
            archive.writestr(path, data)
    return buf.getvalue()
