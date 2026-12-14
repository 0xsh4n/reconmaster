"""Scan exports — per-category files and a single ZIP bundle (PROMPT 05).

Every artifact is derived from a finished scan's ``results`` dict: the
professional report ([[report]]), the normalized findings ([[findings]]), the
five structured inventories ([[inventory]]) and methodology coverage
([[checklist]]). ``collect`` returns only the artifacts that actually have data,
and ``bundle`` zips them under a tidy folder layout.
"""

from __future__ import annotations

import csv
import io
import json
import zipfile

from . import inventory, pdf_report, report


def findings_csv(results: dict) -> str:
    items = (results.get("assessment") or {}).get("findings", []) or []
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["Severity", "Confidence", "Status", "Category", "Title", "Asset",
                "Endpoint", "Evidence", "CVE", "First Seen", "Last Seen"])
    for f in items:
        w.writerow([f.get("severity"), f.get("confidence"), f.get("status", ""),
                    f.get("category"), f.get("title"), f.get("asset"), f.get("endpoint"),
                    f.get("evidence"), f.get("cve") or "", f.get("first_seen", ""),
                    f.get("last_seen", "")])
    return buf.getvalue()


def checklist_csv(results: dict) -> str:
    from . import checklist as cl_mod
    cov = results.get("checklist") or cl_mod.coverage(results)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["#", "Phase", "Task", "Type", "Status", "Evidence"])
    for it in cov.get("items", []):
        w.writerow([it["id"], it["phase"], it["task"], it["type"], it["status"], it["evidence"]])
    return buf.getvalue()


def collect(results: dict) -> list[tuple[str, str, bytes]]:
    """Return [(zip_path, mimetype, bytes)] for every artifact that has data."""
    items: list[tuple[str, str, bytes]] = []

    def add(path: str, text: str, mime: str = "text/plain") -> None:
        if text and text.strip():
            items.append((path, mime, text.encode("utf-8")))

    add("report.html", report.build_html_report(results), "text/html")
    pdf_bytes = pdf_report.build_pdf_report(results)
    if pdf_bytes:
        items.append(("report.pdf", "application/pdf", pdf_bytes))
    add("report.md", report.build_markdown_report(results), "text/markdown")
    add("results.json", json.dumps(results, indent=2, default=str), "application/json")

    a = results.get("assessment") or {}
    if a.get("findings"):
        add("findings/findings.csv", findings_csv(results), "text/csv")
        add("findings/findings.json", json.dumps(a, indent=2, default=str), "application/json")

    for name in inventory.INVENTORIES:
        add(f"inventory/{name}.csv", inventory.build_csv(name, results), "text/csv")

    if results.get("checklist"):
        add("methodology/checklist.csv", checklist_csv(results), "text/csv")
    return items


def manifest(results: dict) -> list[dict]:
    """A light listing (path + size) of what a bundle would contain — for the UI."""
    return [{"path": p, "bytes": len(b)} for p, _m, b in collect(results)]


def bundle(results: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, _mime, data in collect(results):
            z.writestr(path, data)
    return buf.getvalue()
