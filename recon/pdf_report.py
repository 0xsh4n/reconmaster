"""Pure-Python consultancy-grade PDF 1.4 report generator.

Zero external dependencies. Renders a multi-page, white-background technical
security assessment PDF directly from ``recon.report.build_report_context`` with:
  - Dedicated cover page (author 0xsh4n, classification, metadata)
  - Document control & revision table
  - Executive summary, scope/methodology, attack-surface overview
  - Vulnerability summary, detailed findings (ID, CVSS 4.0, evidence, repro)
  - Informational observations, remediation roadmap, and appendix
  - Running headers, footers, page numbers ("Page X of Y"), and bordered tables
"""

from __future__ import annotations

import textwrap
from typing import Any
from urllib.parse import urlsplit

from .report import _SEV_ORDER, build_report_context

# A4 dimensions in PostScript points (1/72 inch)
PAGE_W = 595.0
PAGE_H = 842.0
MARGIN_L = 48.0
MARGIN_R = 48.0
MARGIN_T = 62.0
MARGIN_B = 56.0
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

# Palette (White background, Charcoal text, Navy & Deep Red accents)
C_NAVY = (0.118, 0.227, 0.373)     # #1e3a5f
C_RED = (0.600, 0.106, 0.106)      # #991b1b
C_INK = (0.122, 0.161, 0.216)      # #1f2937
C_MUTED = (0.380, 0.420, 0.480)    # #616b7a
C_LINE = (0.820, 0.835, 0.859)     # #d1d5db
C_SURF = (0.965, 0.973, 0.984)     # #f6f8fb
C_WHITE = (1.0, 1.0, 1.0)

SEV_COLORS = {
    "critical": (0.600, 0.106, 0.106),
    "high": (0.761, 0.255, 0.047),
    "medium": (0.706, 0.325, 0.035),
    "low": (0.118, 0.227, 0.373),
    "info": (0.294, 0.333, 0.388),
}


def _pdf_str(text: Any) -> str:
    """Escape a string as a Latin-1 safe PDF literal string."""
    s = str(text or "")
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("\t", "  ")
    # Replace common Unicode punctuation with ASCII equivalents for Type1 Helvetica
    repl = {
        "\u2014": "-", "\u2013": "-", "\u2192": "->", "\u2026": "...",
        "\u00b7": "|", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2248": "~", "\u2713": "OK", "\u26a0": "!",
    }
    for k, v in repl.items():
        s = s.replace(k, v)
    s = s.encode("latin-1", "replace").decode("latin-1")
    s = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return f"({s})"


class _PDFCanvas:
    """Multi-page PDF 1.4 layout builder using built-in Type1 fonts."""

    def __init__(self, header_title: str, classification: str, author: str):
        self.header_title = header_title
        self.classification = classification
        self.author = author
        self.pages: list[list[str]] = []
        self.cover_pages: set[int] = set()
        self.y = PAGE_H - MARGIN_T
        self.new_page(is_cover=True)

    def new_page(self, is_cover: bool = False) -> None:
        self.pages.append([])
        if is_cover:
            self.cover_pages.add(len(self.pages) - 1)
        self.y = PAGE_H - MARGIN_T

    def _cur(self) -> list[str]:
        return self.pages[-1]

    def _ensure(self, needed_h: float) -> None:
        if self.y - needed_h < MARGIN_B:
            self.new_page(is_cover=False)

    def rect(self, x: float, y: float, w: float, h: float, *, fill=None, stroke=None, lw: float = 0.6) -> None:
        cmds = ["q"]
        if lw:
            cmds.append(f"{lw:.2f} w")
        if fill:
            cmds.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke:
            cmds.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG")
        cmds.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill and stroke:
            cmds.append("B")
        elif fill:
            cmds.append("f")
        else:
            cmds.append("S")
        cmds.append("Q")
        self._cur().append(" ".join(cmds))

    def line(self, x1: float, y1: float, x2: float, y2: float, *, color=C_LINE, lw: float = 0.7) -> None:
        self._cur().append(
            f"q {lw:.2f} w {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG "
            f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"
        )

    def text(self, x: float, y: float, s: str, *, font: str = "F1", size: float = 10.0, color=C_INK) -> None:
        self._cur().append(
            f"BT /{font} {size:.1f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
            f"1 0 0 1 {x:.2f} {y:.2f} Tm {_pdf_str(s)} Tj ET"
        )

    def section_heading(self, title: str) -> None:
        self._ensure(36)
        self.y -= 8
        self.text(MARGIN_L, self.y, title, font="F2", size=14.0, color=C_NAVY)
        self.y -= 5
        self.line(MARGIN_L, self.y, PAGE_W - MARGIN_R, self.y, color=C_NAVY, lw=1.2)
        self.y -= 14

    def subheading(self, title: str) -> None:
        self._ensure(24)
        self.y -= 4
        self.text(MARGIN_L, self.y, title, font="F2", size=11.0, color=C_INK)
        self.y -= 14

    def paragraph(self, text: str, *, size: float = 9.5, color=C_INK, font: str = "F1", indent: float = 0.0) -> None:
        if not text:
            return
        max_chars = max(25, int((CONTENT_W - indent) / (size * 0.50)))
        lines = []
        for raw_ln in str(text).splitlines():
            lines.extend(textwrap.wrap(raw_ln, width=max_chars) or [""])
        lh = size * 1.42
        for ln in lines:
            self._ensure(lh + 4)
            self.text(MARGIN_L + indent, self.y, ln, font=font, size=size, color=color)
            self.y -= lh
        self.y -= 4

    def kv_table(self, rows: list[tuple[str, Any]], key_w: float = 140.0) -> None:
        clean = [(str(k), str(v)) for k, v in rows if v not in (None, "", [], {})]
        if not clean:
            return
        val_w = CONTENT_W - key_w
        max_v_chars = max(24, int((val_w - 12) / 4.7))
        max_k_chars = max(14, int((key_w - 10) / 4.9))
        for k, v in clean:
            k_lines = textwrap.wrap(k, width=max_k_chars) or [k]
            v_lines = []
            for raw_ln in v.splitlines():
                v_lines.extend(textwrap.wrap(raw_ln, width=max_v_chars) or [""])
            n_lines = max(len(k_lines), len(v_lines))
            row_h = n_lines * 12.5 + 8.0
            self._ensure(row_h + 2)
            top_y = self.y
            bot_y = top_y - row_h
            self.rect(MARGIN_L, bot_y, key_w, row_h, fill=C_SURF, stroke=C_LINE, lw=0.5)
            self.rect(MARGIN_L + key_w, bot_y, val_w, row_h, fill=C_WHITE, stroke=C_LINE, lw=0.5)
            for idx, kl in enumerate(k_lines):
                self.text(MARGIN_L + 6, top_y - 12 - idx * 12.0, kl, font="F2", size=8.8, color=C_NAVY)
            for idx, vl in enumerate(v_lines):
                self.text(MARGIN_L + key_w + 6, top_y - 12 - idx * 12.0, vl, font="F1", size=8.8, color=C_INK)
            self.y = bot_y
        self.y -= 10

    def data_table(self, headers: list[str], rows: list[list[str]], col_ratios: list[float]) -> None:
        if not rows:
            return
        widths = [CONTENT_W * r for r in col_ratios]

        def draw_header():
            hdr_h = 20.0
            self._ensure(hdr_h + 18)
            x = MARGIN_L
            bot_y = self.y - hdr_h
            for h_txt, w in zip(headers, widths):
                self.rect(x, bot_y, w, hdr_h, fill=C_NAVY, stroke=C_NAVY, lw=0.5)
                self.text(x + 5, self.y - 13.5, h_txt[:int(w / 5.0)], font="F2", size=8.5, color=C_WHITE)
                x += w
            self.y = bot_y

        draw_header()
        for r_idx, row in enumerate(rows):
            wrapped_cols = []
            max_lines = 1
            for cell, w in zip(row, widths):
                mc = max(8, int((w - 10) / 4.7))
                lines = textwrap.wrap(str(cell or ""), width=mc) or [""]
                wrapped_cols.append(lines)
                max_lines = max(max_lines, len(lines))
            row_h = max_lines * 11.5 + 8.0
            if self.y - row_h < MARGIN_B:
                self.new_page(is_cover=False)
                draw_header()
            bot_y = self.y - row_h
            fill = C_SURF if r_idx % 2 == 1 else C_WHITE
            x = MARGIN_L
            for lines, w in zip(wrapped_cols, widths):
                self.rect(x, bot_y, w, row_h, fill=fill, stroke=C_LINE, lw=0.5)
                for li, ln in enumerate(lines):
                    self.text(x + 5, self.y - 12 - li * 11.5, ln, font="F1", size=8.3, color=C_INK)
                x += w
            self.y = bot_y
        self.y -= 10

    def render_pdf_bytes(self) -> bytes:
        total = len(self.pages)
        page_streams: list[bytes] = []
        for idx, cmds in enumerate(self.pages):
            full = list(cmds)
            if idx not in self.cover_pages:
                # Running header & footer with Page X of Y
                hdr_y = PAGE_H - 34.0
                ftr_y = 30.0
                full.append(
                    f"BT /F1 8.0 Tf {C_MUTED[0]:.3f} {C_MUTED[1]:.3f} {C_MUTED[2]:.3f} rg "
                    f"1 0 0 1 {MARGIN_L:.2f} {hdr_y:.2f} Tm {_pdf_str(self.header_title)} Tj ET"
                )
                full.append(
                    f"BT /F2 8.0 Tf {C_RED[0]:.3f} {C_RED[1]:.3f} {C_RED[2]:.3f} rg "
                    f"1 0 0 1 {PAGE_W - MARGIN_R - 80:.2f} {hdr_y:.2f} Tm {_pdf_str(self.classification)} Tj ET"
                )
                full.append(
                    f"q 0.5 w {C_LINE[0]:.3f} {C_LINE[1]:.3f} {C_LINE[2]:.3f} RG "
                    f"{MARGIN_L:.2f} {hdr_y - 6:.2f} m {PAGE_W - MARGIN_R:.2f} {hdr_y - 6:.2f} l S Q"
                )
                full.append(
                    f"q 0.5 w {C_LINE[0]:.3f} {C_LINE[1]:.3f} {C_LINE[2]:.3f} RG "
                    f"{MARGIN_L:.2f} {ftr_y + 12:.2f} m {PAGE_W - MARGIN_R:.2f} {ftr_y + 12:.2f} l S Q"
                )
                full.append(
                    f"BT /F1 8.0 Tf {C_MUTED[0]:.3f} {C_MUTED[1]:.3f} {C_MUTED[2]:.3f} rg "
                    f"1 0 0 1 {MARGIN_L:.2f} {ftr_y:.2f} Tm {_pdf_str('Author: ' + self.author + ' | Authorized Security Testing Only')} Tj ET"
                )
                pg_lbl = f"Page {idx + 1} of {total}"
                full.append(
                    f"BT /F1 8.0 Tf {C_MUTED[0]:.3f} {C_MUTED[1]:.3f} {C_MUTED[2]:.3f} rg "
                    f"1 0 0 1 {PAGE_W - MARGIN_R - 60:.2f} {ftr_y:.2f} Tm {_pdf_str(pg_lbl)} Tj ET"
                )
            stream_data = "\n".join(full).encode("latin-1", "replace")
            page_streams.append(stream_data)

        # Build PDF object graph:
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        # Then for each page: Page obj + Content stream obj
        objects: list[bytes] = []
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

        first_page_obj = 6
        kids = " ".join(f"{first_page_obj + i * 2} 0 R" for i in range(total))
        objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {total} >>\nendobj\n".encode("ascii"))
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n")
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n")

        for i, st in enumerate(page_streams):
            p_num = first_page_obj + i * 2
            c_num = p_num + 1
            p_obj = (
                f"{p_num} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {int(PAGE_W)} {int(PAGE_H)}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {c_num} 0 R >>\nendobj\n"
            ).encode("ascii")
            c_obj = (
                f"{c_num} 0 obj\n<< /Length {len(st)} >>\nstream\n".encode("ascii")
                + st
                + b"\nendstream\nendobj\n"
            )
            objects.append(p_obj)
            objects.append(c_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)

        xref_pos = len(out)
        n_objs = len(objects) + 1
        out.extend(f"xref\n0 {n_objs}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {n_objs} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def build_pdf_report(results: dict) -> bytes:
    """Render a complete, consultancy-grade PDF report from scan results."""
    ctx = build_report_context(results)
    pdf = _PDFCanvas(
        header_title=f"Bountrex Security Assessment - {ctx['target']}",
        classification=ctx["classification"],
        author=ctx["author"],
    )

    # ---- Cover Page ----
    pdf.y = PAGE_H - 120.0
    pdf.rect(MARGIN_L, pdf.y, 70, 5, fill=C_RED, stroke=None, lw=0)
    pdf.y -= 26
    pdf.text(MARGIN_L, pdf.y, f"{ctx['classification']} | SECURITY ASSESSMENT DELIVERABLE",
             font="F2", size=10.0, color=C_RED)
    pdf.y -= 30
    for ln in textwrap.wrap(ctx["assessment_title"], width=36) or [ctx["assessment_title"]]:
        pdf.text(MARGIN_L, pdf.y, ln, font="F2", size=22.0, color=C_NAVY)
        pdf.y -= 28
    pdf.paragraph("Technical Penetration Testing and Attack-Surface Assessment Report",
                  size=12.0, color=C_MUTED)
    pdf.y -= 24
    pdf.kv_table([
        ("Project Name", ctx["project_name"]),
        ("Client / Organization", ctx["client_org"]),
        ("Primary Target", f"{ctx['target']} ({ctx['kind']})"),
        ("Assessment Profile", ctx["profile"]),
        ("Assessment Period", f"{ctx['started']} to {ctx['finished']}"),
        ("Report Date", ctx["report_date"]),
        ("Author", ctx["author"]),
        ("Classification", ctx["classification"]),
        ("Report Version", ctx["version"]),
    ])

    # ---- Document Control ----
    pdf.new_page(is_cover=False)
    pdf.section_heading("Document Control")
    pdf.data_table(
        ["Field", "Value"],
        [
            ["Document Version", ctx["version"]],
            ["Prepared By", ctx["author"]],
            ["Review Status", "Final Technical Assessment Deliverable"],
            ["Distribution", f"{ctx['classification']} - Authorized Recipients Only"],
            ["Generated", ctx["generated_ts"]],
        ],
        [0.32, 0.68],
    )
    pdf.subheading("Revision History")
    pdf.data_table(
        ["Version", "Date", "Author", "Summary"],
        [[ctx["version"], ctx["report_date"], ctx["author"], "Initial evidence-backed assessment report"]],
        [0.14, 0.20, 0.18, 0.48],
    )

    # ---- 1. Executive Summary ----
    pdf.section_heading("1. Executive Summary")
    pdf.paragraph(ctx["posture"], size=10.5, font="F2", color=C_INK)
    counts = ctx["counts"]
    pdf.kv_table([
        ("Assessment Objective", "Evaluate exposed network services, web applications, APIs, and configurations within authorized scope."),
        ("Authorized Targets", ", ".join(ctx["targets"])),
        ("Resolved IPs", ", ".join(ctx["ips"]) if ctx["ips"] else "None resolved"),
        ("Assessment Window", f"{ctx['started']} -> {ctx['finished']} ({ctx['duration']}s)"),
        ("Finding Counts", " | ".join(f"{s.upper()}: {counts.get(s, 0)}" for s in _SEV_ORDER)),
    ])

    # ---- 2. Scope & Methodology ----
    pdf.section_heading("2. Scope and Methodology")
    excl = (ctx["scope"] or {}).get("excluded_assets") or []
    pdf.kv_table([
        ("Authorized Targets", ", ".join(ctx["targets"])),
        ("Excluded Assets", ", ".join(excl) if excl else "None specified"),
        ("Assessment Type", ctx["profile"]),
        ("Standards Referenced", "OWASP WSTG, OWASP API Security Top 10, OWASP ASVS, PTES, NIST SP 800-115, CVSS 4.0"),
    ])
    if ctx["used_tools"]:
        pdf.subheading("Tools Executed")
        pdf.data_table(
            ["Tool", "Category", "Status", "Duration"],
            [[t["name"], t["category"], t["status"], t["duration"]] for t in ctx["used_tools"]],
            [0.34, 0.24, 0.22, 0.20],
        )
    if ctx["limitations"]:
        pdf.subheading("Testing Limitations")
        for lim in ctx["limitations"]:
            pdf.paragraph(f"- {lim}", size=9.0, indent=6)

    # ---- 3. Attack-Surface Overview ----
    _surface = results.get("agentic_surface") or {}
    _sroutes = _surface.get("discovered_api_routes") or []
    _sunauth = _surface.get("unauthenticated_endpoints") or []
    if ctx["ips"] or ctx["subdomains"] or ctx["ports_map"] or ctx["http_list"] or _sroutes:
        pdf.section_heading("3. Attack-Surface Overview")
        pdf.kv_table([
            ("Resolved IPs", ", ".join(ctx["ips"])),
            ("Subdomains Discovered", str(len(ctx["subdomains"]))),
            ("Technologies", ", ".join(ctx["techs"]) if ctx["techs"] else ""),
        ])
        if ctx["ports_map"]:
            prows = []
            for ip, plist in ctx["ports_map"].items():
                for p in plist or []:
                    prows.append([ip, str(p.get("port", "")), str(p.get("service", "")), str(p.get("banner", ""))])
            if prows:
                pdf.subheading("Open Ports and Services")
                pdf.data_table(["IP", "Port", "Service", "Banner"], prows[:60], [0.25, 0.12, 0.23, 0.40])
        if ctx["http_list"]:
            hrows = [
                [str(h.get("final_url") or h.get("url") or ""), str(h.get("status") or ""),
                 str(h.get("server") or ""), ", ".join(h.get("technologies") or [])]
                for h in ctx["http_list"][:30]
            ]
            pdf.subheading("HTTP Applications")
            pdf.data_table(["URL", "Status", "Server", "Technologies"], hrows, [0.42, 0.12, 0.20, 0.26])
        if _sroutes:
            def _spath(u: Any) -> str:
                try:
                    return urlsplit(str(u)).path or str(u)
                except Exception:
                    return str(u)
            if _sunauth:
                pdf.subheading(f"Unauthenticated API Endpoints ({len(_sunauth)})")
                pdf.paragraph("Endpoints returning a successful response with no authentication. "
                              "Review each for sensitive data exposure or missing access control.",
                              size=9.0)
                urows = [[_spath(r.get("url")), str(r.get("status") or ""), str(r.get("content_type") or "")]
                         for r in _sunauth[:30]]
                pdf.data_table(["Endpoint", "Status", "Content-Type"], urows, [0.52, 0.16, 0.32])
            pdf.subheading(f"Discovered API Surface ({len(_sroutes)})")
            srows = []
            for r in _sroutes[:60]:
                try:
                    access = "Auth-gated" if r.get("gated") else ("Open" if int(r.get("status") or 0) < 300 else "Responds")
                except Exception:
                    access = "Responds"
                srows.append([_spath(r.get("url")), str(r.get("status") or ""), access, str(r.get("content_type") or "")])
            pdf.data_table(["Endpoint", "Status", "Access", "Content-Type"], srows, [0.42, 0.13, 0.19, 0.26])

    _wcov = results.get("wstg_coverage") or {}
    if _wcov.get("items"):
        _wc = _wcov.get("counts", {})
        pdf.subheading(f"WSTG Methodology Coverage "
                       f"({_wc.get('covered', 0)}/{_wcov.get('total', 0)} applicable cases tested)")
        pdf.data_table(
            ["Status", "Count"],
            [["Tested (validator ran / finding maps to it)", str(_wc.get("covered", 0))],
             ["Partial (surface touched, not confirmed)", str(_wc.get("partial", 0))],
             ["Blocked (needs a later-phase capability)", str(_wc.get("blocked", 0))],
             ["Manual (human analysis)", str(_wc.get("manual", 0))]],
            [0.72, 0.28],
        )
        _covids = [i for i in _wcov["items"] if i["status"] == "covered"][:30]
        if _covids:
            pdf.data_table(["Tested case", "Name"],
                           [[i["id"], i["name"][:58]] for i in _covids], [0.3, 0.7])

    # ---- 4. Vulnerability Summary ----
    pdf.section_heading("4. Vulnerability Summary")
    pdf.data_table(
        ["Severity", "Count"],
        [[s.upper(), str(counts.get(s, 0))] for s in _SEV_ORDER],
        [0.65, 0.35],
    )

    # ---- 5. Detailed Findings ----
    pdf.section_heading(f"5. Detailed Findings ({len(ctx['vulns'])})")
    if not ctx["vulns"]:
        pdf.paragraph("No confirmed or candidate vulnerabilities above informational severity were identified.")
    for f in ctx["vulns"]:
        pdf._ensure(90)
        sev_col = SEV_COLORS.get(f["severity"], C_NAVY)
        pdf.rect(MARGIN_L, pdf.y - 18, 58, 16, fill=sev_col, stroke=None, lw=0)
        pdf.text(MARGIN_L + 5, pdf.y - 13, f["severity"].upper(), font="F2", size=8.5, color=C_WHITE)
        pdf.text(MARGIN_L + 66, pdf.y - 13, f"{f['id']} - {f['title']}"[:78], font="F2", size=10.5, color=C_NAVY)
        pdf.y -= 24
        cvss_s = f"CVSS {f['cvss_version']}: {f['cvss_score']} ({f['cvss_vector']})" if f.get("cvss_score") is not None else "N/A"
        _wstg_cwe = " · ".join(p for p in (
            f.get("wstg", ""),
            ", ".join(f"CWE-{c}" for c in f.get("cwe", [])),
        ) if p)
        pdf.kv_table([
            ("Category", f["category"]),
            ("WSTG / CWE", _wstg_cwe),
            ("Validation Status", f"{f['validation_status']} (confidence: {f['confidence']})"),
            ("CVSS", cvss_s),
            ("Affected Asset", f["asset"]),
            ("Affected Endpoint", f["endpoint"]),
            ("Description", f["description"]),
            ("Evidence", f["evidence"]),
            ("Security Impact", f["security_impact"]),
            ("Remediation", f["remediation"]),
        ])

    # ---- 6. Informational Observations ----
    if ctx["infos"]:
        pdf.section_heading(f"6. Informational Observations ({len(ctx['infos'])})")
        for f in ctx["infos"]:
            pdf.subheading(f"{f['id']} - {f['title']}")
            pdf.kv_table([
                ("Endpoint", f["endpoint"]),
                ("Evidence", f["evidence"]),
                ("Notes", f["description"]),
            ])

    # ---- 7. Remediation Roadmap ----
    if ctx["roadmap"]:
        pdf.section_heading("7. Remediation Roadmap")
        pdf.data_table(
            ["Priority", "ID", "Severity", "Finding", "Action"],
            [[r["priority"], r["finding_id"], r["severity"], r["title"], r["action"]] for r in ctx["roadmap"]],
            [0.20, 0.10, 0.12, 0.25, 0.33],
        )

    # ---- 8. Appendix ----
    pdf.section_heading("8. Appendix")
    if ctx["agent_events"]:
        pdf.subheading("Autonomous Assessment Event Records")
        pdf.data_table(
            ["Time", "Kind", "Phase", "Summary"],
            [[e.get("ts", ""), e.get("kind", ""), e.get("phase", ""), e.get("summary", "")]
             for e in ctx["agent_events"][:60]],
            [0.12, 0.16, 0.24, 0.48],
        )
    pdf.subheading("Glossary")
    pdf.data_table(
        ["Term", "Definition"],
        [
            ["Confirmed", "Verified with direct, non-destructive response evidence."],
            ["Needs Manual Verification", "Suspicious indicator requiring human confirmation."],
            ["CVSS 4.0", "Common Vulnerability Scoring System version 4.0 base metric. Category-based vectors are baseline estimates and should be reviewed against evidence."],
        ],
        [0.30, 0.70],
    )

    return pdf.render_pdf_bytes()
