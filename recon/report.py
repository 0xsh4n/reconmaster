"""Consultancy-grade security assessment report engine (HTML, Markdown, shared model).

Produces white-background, print-ready penetration testing deliverables modeled
after enterprise security consulting reports. All claims are strictly backed by
collected assessment evidence; secrets are never echoed in the clear.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from . import cvss as cvss_mod
from . import toolregistry
from . import wstg as wstg_mod
from .ai import redact_secret


_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_VULN_SEVS = ("critical", "high", "medium", "low")


# --------------------------------------------------------------------------- #
# Minimal safe Markdown -> HTML helper
# --------------------------------------------------------------------------- #
def md_to_html(text: str) -> str:
    if not text:
        return ""
    lines = text.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    in_ul = in_ol = in_code = False

    def close_lists():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    for line in lines:
        if line.strip().startswith("```"):
            if in_code:
                out.append("</code></pre>")
                in_code = False
            else:
                close_lists()
                out.append("<pre><code>")
                in_code = True
            continue
        if in_code:
            out.append(html.escape(line))
            continue

        stripped = line.strip()
        if not stripped:
            close_lists()
            continue

        h = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if h:
            close_lists()
            level = len(h.group(1))
            out.append(f"<h{level}>{_inline(h.group(2))}</h{level}>")
            continue

        ol = re.match(r"^\d+[.)]\s+(.*)$", stripped)
        if ol:
            if not in_ol:
                close_lists()
                out.append("<ol>")
                in_ol = True
            out.append(f"<li>{_inline(ol.group(1))}</li>")
            continue

        ul = re.match(r"^[-*+]\s+(.*)$", stripped)
        if ul:
            if not in_ul:
                close_lists()
                out.append("<ul>")
                in_ul = True
            out.append(f"<li>{_inline(ul.group(1))}</li>")
            continue

        close_lists()
        out.append(f"<p>{_inline(stripped)}</p>")

    if in_code:
        out.append("</code></pre>")
    close_lists()
    return "\n".join(out)


def _inline(text: str) -> str:
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        r'<a href="\2" target="_blank" rel="noopener">\1</a>',
        text,
    )
    return text


# --------------------------------------------------------------------------- #
# Shared evidence-driven report data model (used by HTML, PDF, and Markdown)
# --------------------------------------------------------------------------- #
def _posture_line(counts: dict, total: int) -> str:
    """One factual sentence derived from counts — never a fabricated verdict."""
    crit, high = counts.get("critical", 0), counts.get("high", 0)
    med = counts.get("medium", 0)
    if crit:
        return (
            f"{crit} critical and {high} high-severity finding(s) require prompt remediation."
        )
    if high:
        return f"{high} high-severity finding(s) should be prioritized for remediation."
    if med:
        return f"No critical or high-severity issues were identified; {med} medium-severity item(s) warrant attention."
    if total:
        return "Only low-severity or informational observations were identified."
    return "No security findings were produced from the collected assessment evidence."


def _derive_impact(f: dict) -> str:
    """Concise, non-exaggerated technical security impact derived from category & evidence."""
    cat = (f.get("category") or "").lower()
    if "sql" in cat:
        return "Unsanitized input reaches database query execution, creating risk of unauthorized data disclosure or query manipulation."
    if "cross-site" in cat or "xss" in cat:
        return "Unencoded user input rendered in an HTML response can allow arbitrary client-side script execution in victim browsers."
    if "cors" in cat:
        return "Arbitrary origin reflection with credentials permits untrusted third-party origins to issue authenticated cross-origin reads."
    if "sensitive file" in cat or "environment" in cat or "secret" in cat:
        return "Publicly accessible configuration files or client-side credentials expose internal secrets or service parameters."
    if "api" in cat:
        return "Missing authentication or overly permissive API exposure increases unauthorized access to application operations."
    if "tls" in cat:
        return "Weak or expired TLS configuration reduces transport confidentiality and integrity guarantees."
    if "exposed service" in cat:
        return "Network-accessible management or datastore services increase attack surface if not restricted by network ACLs and authentication."
    if "cookie" in cat:
        return "Cookies missing Secure, HttpOnly, or SameSite attributes increase exposure to interception or cross-site attacks."
    if "security headers" in cat:
        return "Absence of defense-in-depth HTTP headers reduces browser-side mitigation against framing, MIME sniffing, or script injection."
    return "Observed behavior deviates from standard security hardening baselines and warrants review against application requirements."


def _derive_repro(f: dict) -> list[str]:
    if f.get("reproduction_steps"):
        return [str(x) for x in f["reproduction_steps"]]
    if f.get("request_evidence"):
        steps = [str(f["request_evidence"])]
        if f.get("response_evidence"):
            steps.append(f"Observed response: {f['response_evidence']}")
        return steps
    ep = f.get("endpoint") or f.get("asset") or ""
    ev = f.get("evidence") or ""
    if ep and ev:
        return [f"Inspect target endpoint/service: {ep}", f"Observed evidence: {ev}"]
    return []


def _enrich_finding(f: dict, idx: int) -> dict[str, Any]:
    sev = (f.get("severity") or "info").lower()
    if sev not in _SEV_ORDER:
        sev = "info"
    cvss = f.get("cvss") or cvss_mod.score_finding(f)
    val_status = f.get("validation_status") or (
        "confirmed" if f.get("confidence") == "confirmed" else "needs_manual_verification"
    )
    fid = f"RM-{idx:03d}"
    # WSTG/CWE tag: use the finding's own tag, else derive from its category so
    # every finding is traceable to the methodology (single source: wstg module).
    _wtag = wstg_mod.tag_for_category(f.get("category")) or {}
    _wstg_id = f.get("wstg") or _wtag.get("wstg", "")
    _cwe_list = list(f.get("cwe") or _wtag.get("cwe", []))
    return {
        "id": fid,
        "title": f.get("title") or "Security observation",
        "category": f.get("category") or "General",
        "severity": sev,
        "confidence": f.get("confidence") or "needs-validation",
        "validation_status": val_status,
        "history_status": f.get("status") or "new",
        "cvss_version": cvss.get("version", "4.0"),
        "cvss_score": cvss.get("score"),
        "cvss_vector": cvss.get("vector") or "",
        "asset": f.get("asset") or "",
        "endpoint": f.get("endpoint") or f.get("asset") or "",
        "description": f.get("description") or f"Observed {f.get('category', 'issue')} on target asset.",
        "technical_details": f.get("technical_details") or f.get("why_suspicious") or f.get("evidence") or "",
        "evidence": f.get("evidence") or "",
        "request_evidence": f.get("request_evidence") or "",
        "response_evidence": f.get("response_evidence") or "",
        "reproduction_steps": _derive_repro(f),
        "security_impact": f.get("security_impact") or _derive_impact(f),
        "remediation": f.get("remediation") or "Apply vendor/framework hardening guidance and validate remediation.",
        "references": list(f.get("references") or []),
        "cve": f.get("cve"),
        "wstg": _wstg_id,
        "cwe": _cwe_list,
        "first_seen": f.get("first_seen") or "",
    }


def _build_roadmap(vulns: list[dict[str, Any]]) -> list[dict[str, str]]:
    if not vulns:
        return []
    priority_map = {
        "critical": ("P1 — Immediate (24–72 hours)", "Direct exposure / high-impact compromise potential"),
        "high": ("P2 — Short Term (1–2 weeks)", "Significant security weakness on reachable surface"),
        "medium": ("P3 — Planned (30 days)", "Moderate weakness or configuration gap"),
        "low": ("P4 — Hardening (Next release)", "Defense-in-depth and baseline hygiene"),
    }
    rows = []
    for v in vulns:
        prio, rationale = priority_map.get(v["severity"], ("P4 — Hardening", "Defense-in-depth"))
        rows.append({
            "priority": prio,
            "finding_id": v["id"],
            "title": v["title"],
            "severity": v["severity"].upper(),
            "endpoint": v["endpoint"],
            "action": v["remediation"],
            "rationale": rationale,
        })
    return rows


def build_report_context(results: dict) -> dict[str, Any]:
    """Build normalized, evidence-only consultancy report data from scan results."""
    r = results or {}
    target = r.get("target") or "target"
    targets = r.get("targets") or [target]
    profile = r.get("profile") or r.get("workflow") or "standard"
    mode_label = "Autonomous Penetration Test" if r.get("assessment_mode") == "autonomous" else "Security Reconnaissance Assessment"
    started = r.get("started") or "Not recorded"
    finished = r.get("finished") or "Not recorded"
    duration = r.get("duration") or 0
    report_date = datetime.now().strftime("%Y-%m-%d")
    generated_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    a = r.get("assessment") or {}
    raw_findings = list(a.get("findings") or [])
    raw_findings.sort(
        key=lambda x: _SEV_ORDER.index((x.get("severity") or "info").lower())
        if (x.get("severity") or "info").lower() in _SEV_ORDER else 99
    )

    enriched = [_enrich_finding(f, i + 1) for i, f in enumerate(raw_findings)]
    vulns = [f for f in enriched if f["severity"] in _VULN_SEVS]
    infos = [f for f in enriched if f["severity"] == "info"]

    counts = dict(a.get("counts") or {s: 0 for s in _SEV_ORDER})
    for s in _SEV_ORDER:
        counts.setdefault(s, sum(1 for f in enriched if f["severity"] == s))
    total = len(enriched)

    res = r.get("resolution") or {}
    ips = list(res.get("ips") or [])
    subs = list((r.get("subdomains") or {}).get("subdomains") or [])
    ports_map = r.get("ports") or {}
    http_list = [h for h in (r.get("http") or []) if not h.get("error")]
    techs = sorted({t for h in http_list for t in (h.get("technologies") or [])})
    openapi_docs = r.get("openapi") or []
    scope = r.get("scope") or {}

    # Tool inventory from actual tool_runs + registered capabilities
    tool_runs = list(r.get("tool_runs") or [])
    used_tools: list[dict[str, str]] = []
    seen_t = set()
    for tr in tool_runs:
        tn = tr.get("tool") or "unknown"
        if tn not in seen_t:
            seen_t.add(tn)
            reg = toolregistry.get(tn)
            used_tools.append({
                "name": tn,
                "category": reg["category"] if reg else "native",
                "status": tr.get("status", "done"),
                "duration": f"{tr.get('duration', 0)}s" if tr.get("duration") is not None else "—",
            })

    limitations: list[str] = []
    if not r.get("active"):
        limitations.append("Assessment ran in passive mode; no active probing or validation requests were sent to the target.")
    if r.get("profile") == "active_controlled":
        limitations.append("Active controlled mode excluded intrusive injection and exploitation checks.")
    if not any(tr.get("tool") in ("nuclei", "nmap", "katana") for tr in tool_runs):
        limitations.append("Docker-backed scanners were either not triggered or unavailable during this run; native modules were used.")
    if not openapi_docs:
        limitations.append("No authenticated multi-role API session testing was executed unless explicit test identities were configured.")

    return {
        "project_name": r.get("project_name") or f"Engagement — {target}",
        "assessment_title": f"{mode_label}: {target}",
        "client_org": r.get("client_org") or "Authorized Engagement Client",
        "target": target,
        "targets": targets,
        "kind": r.get("kind") or "domain",
        "registered_domain": r.get("registered_domain") or "",
        "profile": profile,
        "started": started,
        "finished": finished,
        "duration": duration,
        "report_date": report_date,
        "generated_ts": generated_ts,
        "author": "0xsh4n",
        "classification": r.get("classification") or "CONFIDENTIAL",
        "version": "1.0",
        "posture": _posture_line(counts, total),
        "counts": counts,
        "confidence_counts": a.get("confidence_counts") or {},
        "status_counts": a.get("status_counts") or {},
        "total_findings": total,
        "vulns": vulns,
        "infos": infos,
        "roadmap": _build_roadmap(vulns),
        "ips": ips,
        "subdomains": subs,
        "ports_map": ports_map,
        "http_list": http_list,
        "techs": techs,
        "openapi_docs": openapi_docs,
        "dns": r.get("dns") or {},
        "whois": (r.get("whois") or {}).get("data") or {},
        "tls": r.get("tls") or {},
        "asn_geo": r.get("asn_geo") or {},
        "scope": scope,
        "tool_runs": tool_runs,
        "used_tools": used_tools,
        "limitations": limitations,
        "agent_events": list(r.get("agent_events") or []),
        "attack_graph": r.get("attack_graph") or {},
        "ai": r.get("ai") or {},
        "dorks": r.get("dorks") or [],
        "checklist": r.get("checklist") or {},
    }


# --------------------------------------------------------------------------- #
# HTML Report (White-background Consultancy Deliverable)
# --------------------------------------------------------------------------- #
def _kv(pairs) -> str:
    rows = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td>{_fmt(v)}</td></tr>"
        for k, v in pairs if v not in (None, "", [], {})
    )
    return f"<table class='kv'>{rows}</table>" if rows else ""


def _fmt(v) -> str:
    if isinstance(v, (list, tuple)):
        return "<br>".join(html.escape(str(x)) for x in v)
    if isinstance(v, dict):
        return "<br>".join(f"{html.escape(str(k))}: {html.escape(str(val))}" for k, val in v.items())
    return html.escape(str(v))


def _report_safe_results(value: Any, key: str = "") -> Any:
    """Copy raw results while masking fields that can contain credential values."""
    sensitive = {"match", "secret", "secret_value", "api_key", "client_secret",
                 "access_token", "refresh_token", "password", "passwd",
                 "authorization", "private_key"}
    if isinstance(value, dict):
        return {k: _report_safe_results(v, str(k).lower()) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_report_safe_results(item, key) for item in value]
    if key in sensitive and isinstance(value, str) and value:
        return redact_secret(value)
    return value


def _safe_reference(value: Any) -> str | None:
    url = str(value or "")
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    return url if parsed.scheme.lower() in ("http", "https") and parsed.netloc else None


def _render_finding_html(f: dict[str, Any]) -> str:
    sev = f["severity"]
    cvss_txt = f"CVSS {f['cvss_version']}: {f['cvss_score']}" if f.get("cvss_score") is not None else "Informational"
    vec = f.get("cvss_vector") or ""
    repro_html = ""
    if f["reproduction_steps"]:
        repro_html = "<ol class='repro'>" + "".join(
            f"<li>{html.escape(s)}</li>" for s in f["reproduction_steps"]
        ) + "</ol>"
    refs_html = ""
    if f["references"]:
        refs_html = "<br>".join(
            f'<a href="{html.escape(safe_url, quote=True)}" target="_blank" rel="noopener">{html.escape(str(u))}</a>'
            if (safe_url := _safe_reference(u)) else html.escape(str(u))
            for u in f["references"]
        )
    ev_parts = [f["evidence"]]
    if f["request_evidence"]:
        ev_parts.append(f"Request: {f['request_evidence']}")
    if f["response_evidence"] and f["response_evidence"] != f["evidence"]:
        ev_parts.append(f"Response: {f['response_evidence']}")
    ev_block = "<pre class='evpre'>" + html.escape("\n".join(p for p in ev_parts if p)) + "</pre>" if any(ev_parts) else ""

    wstg_cwe = " · ".join(p for p in (
        f.get("wstg", ""),
        ", ".join(f"CWE-{c}" for c in f.get("cwe", [])),
    ) if p)
    rows = [
        ("Finding ID", f["id"]),
        ("Category", f["category"]),
        ("WSTG / CWE", wstg_cwe),
        ("Severity / CVSS", f"{sev.upper()} ({cvss_txt})"),
        ("CVSS Vector (category baseline; validate against evidence)", f"<code>{html.escape(vec)}</code>" if vec else ""),
        ("Validation Status", f"{f['validation_status']} (confidence: {f['confidence']})"),
        ("Affected Asset", f["asset"]),
        ("Affected Endpoint", f["endpoint"]),
        ("CVE", f["cve"] if f.get("cve") and f["cve"] not in ("multiple", "EOL") else ""),
        ("Description", f["description"]),
        ("Technical Details", f["technical_details"] if f["technical_details"] != f["evidence"] else ""),
        ("Security Impact", f["security_impact"]),
        ("Remediation", f["remediation"]),
    ]
    tbl_rows = ""
    for k, val in rows:
        if val not in (None, "", []):
            cell = val if k.startswith("CVSS Vector") else html.escape(str(val))
            tbl_rows += f"<tr><th>{html.escape(k)}</th><td>{cell}</td></tr>"
    if ev_block:
        tbl_rows += f"<tr><th>Evidence</th><td>{ev_block}</td></tr>"
    if repro_html:
        tbl_rows += f"<tr><th>Reproduction Steps</th><td>{repro_html}</td></tr>"
    if refs_html:
        tbl_rows += f"<tr><th>References</th><td>{refs_html}</td></tr>"

    return (
        f"<div class='finding'>"
        f"<h3 class='fhead'>"
        f"<span class='sevtag sev-{html.escape(sev)}'>{html.escape(sev.upper())}</span> "
        f"<span class='fid'>{html.escape(f['id'])}</span> "
        f"{html.escape(f['title'])}"
        f"<span class='confpill'>{html.escape(f['confidence'])}</span>"
        f"</h3>"
        f"<table class='kv ftable'>{tbl_rows}</table>"
        f"</div>"
    )


def build_html_report(results: dict) -> str:
    ctx = build_report_context(results)
    counts = ctx["counts"]

    # Cover Page
    cover = f"""
    <section class="cover page-break">
      <div class="cover-bar"></div>
      <div class="cover-kicker">{html.escape(ctx['classification'])} · SECURITY ASSESSMENT DELIVERABLE</div>
      <h1 class="cover-title">{html.escape(ctx['assessment_title'])}</h1>
      <p class="cover-sub">Technical Penetration Testing &amp; Attack-Surface Assessment Report</p>
      <table class="kv cover-meta">
        <tr><th>Project Name</th><td>{html.escape(ctx['project_name'])}</td></tr>
        <tr><th>Client / Organization</th><td>{html.escape(ctx['client_org'])}</td></tr>
        <tr><th>Primary Target</th><td><code>{html.escape(ctx['target'])}</code> ({html.escape(ctx['kind'])})</td></tr>
        <tr><th>Assessment Profile</th><td>{html.escape(ctx['profile'])}</td></tr>
        <tr><th>Assessment Period</th><td>{html.escape(str(ctx['started']))} to {html.escape(str(ctx['finished']))}</td></tr>
        <tr><th>Report Date</th><td>{html.escape(ctx['report_date'])}</td></tr>
        <tr><th>Author</th><td>{html.escape(ctx['author'])}</td></tr>
        <tr><th>Classification</th><td>{html.escape(ctx['classification'])}</td></tr>
        <tr><th>Report Version</th><td>{html.escape(ctx['version'])}</td></tr>
      </table>
    </section>
    """

    # Document Control
    doc_ctrl = f"""
    <section class="sec page-break">
      <h2>Document Control</h2>
      <table class="data">
        <thead><tr><th>Field</th><th>Value</th></tr></thead>
        <tbody>
          <tr><td>Document Version</td><td>{html.escape(ctx['version'])}</td></tr>
          <tr><td>Prepared By</td><td>{html.escape(ctx['author'])}</td></tr>
          <tr><td>Review Status</td><td>Final Technical Assessment Deliverable</td></tr>
          <tr><td>Distribution Classification</td><td>{html.escape(ctx['classification'])} — Authorized Recipients Only</td></tr>
          <tr><td>Generated</td><td>{html.escape(ctx['generated_ts'])}</td></tr>
        </tbody>
      </table>
      <h3>Revision History</h3>
      <table class="data">
        <thead><tr><th>Version</th><th>Date</th><th>Author</th><th>Summary</th></tr></thead>
        <tbody>
          <tr><td>{html.escape(ctx['version'])}</td><td>{html.escape(ctx['report_date'])}</td><td>{html.escape(ctx['author'])}</td><td>Initial evidence-backed assessment report</td></tr>
        </tbody>
      </table>
    </section>
    """

    # 1. Executive Summary
    sev_chips = "".join(
        f"<span class='sevchip sev-{s}'>{counts.get(s, 0)} {s}</span>"
        for s in _SEV_ORDER
    )
    exec_sum = f"""
    <section class="sec">
      <h2>1. Executive summary</h2>
      <p class="posture">{html.escape(ctx['posture'])}</p>
      <div class="sevbar">{sev_chips}</div>
      {_kv([
          ("Assessment Objective", "Evaluate exposed network services, web applications, APIs, and configurations within authorized scope."),
          ("Primary Target", ctx['target']),
          ("Authorized Targets", ", ".join(ctx['targets'])),
          ("Resolved IPs", ctx['ips']),
          ("Assessment Window", f"{ctx['started']} -> {ctx['finished']} ({ctx['duration']}s)"),
          ("Total Findings", ctx['total_findings']),
      ])}
    </section>
    """

    # 2. Scope and Methodology
    excluded = (ctx["scope"] or {}).get("excluded_assets") or []
    tools_rows = "".join(
        f"<tr><td>{html.escape(t['name'])}</td><td>{html.escape(t['category'])}</td><td>{html.escape(t['status'])}</td><td>{html.escape(t['duration'])}</td></tr>"
        for t in ctx["used_tools"]
    )
    tools_tbl = (
        f"<h3>Tools Executed</h3><table class='data'><thead><tr><th>Tool</th><th>Category</th><th>Status</th><th>Duration</th></tr></thead><tbody>{tools_rows}</tbody></table>"
        if tools_rows else ""
    )
    lim_html = (
        "<h3>Testing Limitations</h3><ul>" + "".join(f"<li>{html.escape(l)}</li>" for l in ctx["limitations"]) + "</ul>"
        if ctx["limitations"] else ""
    )
    scope_sec = f"""
    <section class="sec">
      <h2>2. Scope and Methodology</h2>
      {_kv([
          ("Authorized Targets", ", ".join(ctx['targets'])),
          ("Excluded Assets", ", ".join(excluded) if excluded else "None specified"),
          ("Assessment Type", ctx['profile']),
          ("Referenced Methodologies", "OWASP Web Security Testing Guide (WSTG), OWASP API Security Top 10, OWASP ASVS, PTES, NIST SP 800-115, CVSS 4.0"),
      ])}
      <p class="note">References to industry frameworks describe testing alignment and scoring conventions only and do not constitute formal compliance certification.</p>
      {tools_tbl}
      {lim_html}
    </section>
    """

    # 3. Attack-Surface Overview
    as_blocks = []
    if ctx["ips"] or ctx["subdomains"]:
        as_blocks.append(_kv([
            ("Resolved IP Addresses", ctx["ips"]),
            ("Subdomains Discovered", len(ctx["subdomains"])),
            ("Technologies Identified", ", ".join(ctx["techs"]) if ctx["techs"] else None),
        ]))
    if ctx["subdomains"]:
        prov = (results.get("subdomains") or {}).get("provenance") or {}
        srows = "".join(
            f"<tr><td><code>{html.escape(s)}</code></td><td>{html.escape(', '.join(prov.get(s, [])) or 'osint')}</td></tr>"
            for s in ctx["subdomains"][:100]
        )
        as_blocks.append(f"<h3>Subdomains ({len(ctx['subdomains'])})</h3><table class='data'><thead><tr><th>Subdomain</th><th>Source</th></tr></thead><tbody>{srows}</tbody></table>")
    if ctx["ports_map"]:
        prows = ""
        for ip, plist in ctx["ports_map"].items():
            for p in plist or []:
                prows += f"<tr><td>{html.escape(ip)}</td><td>{p.get('port')}</td><td>{html.escape(str(p.get('service', '')))}</td><td>{html.escape(str(p.get('banner', '')))}</td></tr>"
        if prows:
            as_blocks.append(f"<h3>Open Ports &amp; Services</h3><table class='data'><thead><tr><th>IP</th><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>{prows}</tbody></table>")
    if ctx["http_list"]:
        hrows = "".join(
            f"<tr><td><code>{html.escape(h.get('final_url') or h.get('url') or '')}</code></td>"
            f"<td>{html.escape(str(h.get('status', '')))}</td>"
            f"<td>{html.escape(str(h.get('server') or ''))}</td>"
            f"<td>{html.escape(', '.join(h.get('technologies') or []))}</td></tr>"
            for h in ctx["http_list"][:50]
        )
        as_blocks.append(f"<h3>HTTP Applications</h3><table class='data'><thead><tr><th>URL</th><th>Status</th><th>Server</th><th>Technologies</th></tr></thead><tbody>{hrows}</tbody></table>")
    surface = results.get("agentic_surface") or {}
    sroutes = surface.get("discovered_api_routes") or []
    sunauth = surface.get("unauthenticated_endpoints") or []
    if sroutes:
        def _spath(u: str) -> str:
            try:
                return urlsplit(str(u)).path or str(u)
            except Exception:
                return str(u)
        def _access(r: dict) -> str:
            if r.get("gated"):
                return "<span class='access gated'>Auth-gated</span>"
            try:
                return "<span class='access open'>Open</span>" if int(r.get("status") or 0) < 300 else "<span class='access other'>Responds</span>"
            except Exception:
                return "<span class='access other'>Responds</span>"
        if sunauth:
            ulist = "".join(
                f"<li><code>{html.escape(_spath(r.get('url')))}</code> &mdash; "
                f"HTTP {html.escape(str(r.get('status', '')))} ({html.escape(str(r.get('content_type', '') or 'unknown'))})</li>"
                for r in sunauth[:30]
            )
            as_blocks.append(
                f"<h3>Unauthenticated API Endpoints ({len(sunauth)})</h3>"
                "<p class='note'>These endpoints returned a successful response with no authentication. "
                "Review each for sensitive data exposure or missing access control.</p>"
                f"<ul class='exposed-list'>{ulist}</ul>"
            )
        rrows = "".join(
            f"<tr><td><code>{html.escape(_spath(r.get('url')))}</code></td>"
            f"<td>{html.escape(str(r.get('status', '')))}</td>"
            f"<td>{_access(r)}</td>"
            f"<td>{html.escape(str(r.get('content_type', '') or ''))}</td></tr>"
            for r in sroutes[:80]
        )
        as_blocks.append(
            f"<h3>Discovered API Surface ({len(sroutes)})</h3>"
            "<p class='note'>Endpoints confirmed live by the agent probing generic REST/API conventions "
            "&mdash; the reachable surface, independent of any linked or documented routes.</p>"
            "<table class='data'><thead><tr><th>Endpoint</th><th>Status</th><th>Access</th>"
            f"<th>Content-Type</th></tr></thead><tbody>{rrows}</tbody></table>"
        )
    wstg_cov = results.get("wstg_coverage") or {}
    if wstg_cov.get("items"):
        wc = wstg_cov.get("counts", {})
        wtotal = wstg_cov.get("total", 0)
        wcovered = wc.get("covered", 0)
        _cov_cases = lambda st: [i for i in wstg_cov["items"] if i["status"] == st]
        chips = (
            f"<span class='wcov-chip cov'>{wcovered} tested</span>"
            f"<span class='wcov-chip par'>{wc.get('partial', 0)} partial</span>"
            f"<span class='wcov-chip blk'>{wc.get('blocked', 0)} blocked</span>"
            f"<span class='wcov-chip man'>{wc.get('manual', 0)} manual</span>"
        )
        covered_html = "".join(
            f"<li><code>{html.escape(i['id'])}</code> {html.escape(i['name'])}</li>"
            for i in _cov_cases("covered")[:40])
        blocked_html = "".join(
            f"<li><code>{html.escape(i['id'])}</code> {html.escape(i['name'])} "
            f"<span class='note'>({html.escape(i['reason'])})</span></li>"
            for i in _cov_cases("blocked")[:30])
        as_blocks.append(
            f"<h3>WSTG Methodology Coverage ({wcovered}/{wtotal} applicable cases tested)</h3>"
            "<p class='note'>OWASP Web Security Testing Guide cases applicable to the discovered "
            "surface, scored against what the agent actively exercised. Coverage is evidence-based: "
            "a case counts as tested only when a validator ran or a confirmed finding maps to it.</p>"
            f"<p class='wcov-chips'>{chips}</p>"
            + (f"<p class='wcov-h'>Tested</p><ul class='wcov-list'>{covered_html}</ul>" if covered_html else "")
            + (f"<p class='wcov-h'>Not attempted &mdash; needs a later-phase capability</p>"
               f"<ul class='wcov-list'>{blocked_html}</ul>" if blocked_html else "")
        )
    attack_sec = f"<section class='sec'><h2>3. Attack-Surface Overview</h2>{''.join(as_blocks)}</section>" if as_blocks else ""

    # 4. Vulnerability Summary
    dist_rows = "".join(
        f"<tr><td><span class='sevtag sev-{s}'>{s.upper()}</span></td><td>{counts.get(s, 0)}</td></tr>"
        for s in _SEV_ORDER
    )
    vuln_sum_sec = f"""
    <section class="sec">
      <h2>4. Vulnerability Summary</h2>
      <table class="data">
        <thead><tr><th>Severity</th><th>Count</th></tr></thead>
        <tbody>{dist_rows}</tbody>
      </table>
    </section>
    """

    # 5. Detailed Findings (Critical..Low)
    if ctx["vulns"]:
        vulns_html = "".join(_render_finding_html(f) for f in ctx["vulns"])
        findings_sec = f"<section class='sec'><h2>5. Findings ({len(ctx['vulns'])})</h2>{vulns_html}</section>"
    else:
        findings_sec = "<section class='sec'><h2>5. Findings (0)</h2><p>No confirmed or candidate vulnerabilities above informational severity were identified.</p></section>"

    # 6. Informational Observations
    info_sec = ""
    if ctx["infos"]:
        info_html = "".join(_render_finding_html(f) for f in ctx["infos"])
        info_sec = f"<section class='sec'><h2>6. Informational Observations ({len(ctx['infos'])})</h2>{info_html}</section>"

    # 7. Remediation Roadmap
    roadmap_sec = ""
    if ctx["roadmap"]:
        rrows = "".join(
            f"<tr><td>{html.escape(r['priority'])}</td><td>{html.escape(r['finding_id'])}</td>"
            f"<td>{html.escape(r['severity'])}</td><td>{html.escape(r['title'])}</td>"
            f"<td>{html.escape(r['action'])}</td></tr>"
            for r in ctx["roadmap"]
        )
        roadmap_sec = f"""
        <section class="sec">
          <h2>7. Remediation Roadmap</h2>
          <table class="data">
            <thead><tr><th>Priority</th><th>ID</th><th>Severity</th><th>Finding</th><th>Recommended Action</th></tr></thead>
            <tbody>{rrows}</tbody>
          </table>
        </section>
        """

    # 8. Appendix
    app_parts = []
    if ctx["dns"] and ctx["dns"].get("records"):
        app_parts.append("<h3>DNS &amp; Email Security</h3>" + _kv(sorted(ctx["dns"]["records"].items())))
    if ctx["tls"] and not ctx["tls"].get("error"):
        app_parts.append("<h3>TLS Certificate Details</h3>" + _kv([
            ("Subject", ctx["tls"].get("subject")),
            ("Issuer", ctx["tls"].get("issuer")),
            ("Valid Until", ctx["tls"].get("not_after")),
            ("Protocol / Cipher", f"{ctx['tls'].get('tls_version', '')} / {ctx['tls'].get('cipher', '')}"),
        ]))
    if ctx["agent_events"]:
        ev_rows = "".join(
            f"<tr><td>{html.escape(e.get('ts', ''))}</td><td>{html.escape(e.get('kind', ''))}</td>"
            f"<td>{html.escape(e.get('phase', ''))}</td><td>{html.escape(e.get('summary', ''))}</td></tr>"
            for e in ctx["agent_events"][:100]
        )
        app_parts.append(f"<h3>Autonomous Decision &amp; Testing Log</h3><table class='data'><thead><tr><th>Time</th><th>Event</th><th>Phase</th><th>Summary</th></tr></thead><tbody>{ev_rows}</tbody></table>")
    app_parts.append("""
      <h3>Glossary</h3>
      <table class="data">
        <tbody>
          <tr><td>Confirmed</td><td>Reproduced and verified with direct, non-destructive response evidence.</td></tr>
          <tr><td>Needs Manual Verification</td><td>Suspicious indicator or banner observation requiring human validation.</td></tr>
          <tr><td>CVSS 4.0</td><td>Common Vulnerability Scoring System version 4.0 base severity metric.</td></tr>
        </tbody>
      </table>
    """)
    appendix_sec = f"<section class='sec'><h2>8. Appendix</h2>{''.join(app_parts)}</section>"

    ai = ctx["ai"]
    ai_sec = ""
    if ai.get("markdown"):
        ai_sec = f"<section class='sec'><h2>Analyst Notes ({html.escape(str(ai.get('provider') or 'AI'))})</h2><div class='md'>{md_to_html(ai['markdown'])}</div></section>"

    body = "\n".join(
        s for s in (
            cover, doc_ctrl, exec_sum, scope_sec, attack_sec,
            vuln_sum_sec, findings_sec, info_sec, roadmap_sec, ai_sec, appendix_sec,
        ) if s
    )
    safe_results = _report_safe_results(results)
    raw = html.escape(json.dumps(safe_results, indent=2, default=str))
    return _REPORT_TMPL.format(
        target=html.escape(ctx["target"]),
        generated=html.escape(ctx["generated_ts"]),
        author=html.escape(ctx["author"]),
        classification=html.escape(ctx["classification"]),
        body=body,
        raw_json=raw,
    )


_REPORT_TMPL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Assessment Report — {target}</title>
<style>
  @page {{
    size: A4;
    margin: 20mm 18mm 20mm 18mm;
    @top-left {{ content: "Bountrex Security Assessment — {target}"; font: 9pt "Segoe UI", Arial, sans-serif; color: #6b7280; }}
    @top-right {{ content: "{classification}"; font: 700 8.5pt "Segoe UI", Arial, sans-serif; color: #991b1b; }}
    @bottom-left {{ content: "Prepared by {author}"; font: 8.5pt "Segoe UI", Arial, sans-serif; color: #6b7280; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font: 8.5pt "Segoe UI", Arial, sans-serif; color: #6b7280; }}
  }}
  :root {{
    color-scheme: light;
    --bg: #ffffff;
    --surface: #f8fafc;
    --ink: #1f2937;
    --muted: #4b5563;
    --navy: #1e3a5f;
    --accent: #991b1b;
    --line: #d1d5db;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font: 14px/1.6 "IBM Plex Sans", "Segoe UI", Arial, sans-serif;
  }}
  main {{ max-width: 960px; margin: 0 auto; padding: 36px 28px; background: #ffffff; }}
  .doc-header {{
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 2px solid var(--navy); padding-bottom: 10px; margin-bottom: 28px;
    font-size: 12px; color: var(--muted);
  }}
  .cover {{
    padding: 40px 0 32px; border-bottom: 2px solid var(--line); margin-bottom: 28px;
  }}
  .cover-bar {{ width: 72px; height: 5px; background: var(--accent); margin-bottom: 18px; }}
  .cover-kicker {{ font: 700 11px/1.2 "Segoe UI", Arial, sans-serif; letter-spacing: .12em; color: var(--accent); text-transform: uppercase; }}
  .cover-title {{ margin: 10px 0 8px; font: 700 28px/1.2 Georgia, "Times New Roman", serif; color: var(--navy); }}
  .cover-sub {{ margin: 0 0 26px; font-size: 15px; color: var(--muted); }}
  .sec {{ margin: 28px 0; }}
  h2 {{
    margin: 0 0 14px; padding-bottom: 6px; border-bottom: 1.5px solid var(--navy);
    font: 700 18px/1.3 "IBM Plex Sans", "Segoe UI", Arial, sans-serif; color: var(--navy);
  }}
  h3 {{ margin: 18px 0 8px; font: 700 14px/1.3 "IBM Plex Sans", "Segoe UI", Arial, sans-serif; color: var(--ink); }}
  p {{ margin: 0 0 10px; }}
  .posture {{ font-weight: 600; color: var(--ink); font-size: 15px; }}
  .note {{ font-size: 12.5px; color: var(--muted); font-style: italic; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0 16px; font-size: 13px; }}
  table.kv th {{
    text-align: left; width: 210px; padding: 7px 10px; background: var(--surface);
    border: 1px solid var(--line); color: var(--navy); font-weight: 600; vertical-align: top;
  }}
  table.kv td {{ padding: 7px 10px; border: 1px solid var(--line); vertical-align: top; word-break: break-word; }}
  table.data th {{
    text-align: left; padding: 8px 10px; background: var(--navy); color: #ffffff;
    border: 1px solid var(--navy); font-weight: 600;
  }}
  table.data td {{ padding: 7px 10px; border: 1px solid var(--line); vertical-align: top; word-break: break-word; }}
  table.data tbody tr:nth-child(even) td {{ background: #f9fafb; }}
  code, pre {{
    font-family: "IBM Plex Mono", Consolas, monospace; font-size: 12px;
    background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 3px;
  }}
  code {{ padding: 1px 5px; color: #7f1d1d; }}
  pre {{ padding: 10px; overflow-x: auto; white-space: pre-wrap; margin: 0; }}
  .sevbar {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 16px; }}
  .sevchip {{
    font: 700 12px "IBM Plex Mono", monospace; padding: 4px 10px; border: 1px solid var(--line);
    border-radius: 4px; text-transform: uppercase; background: var(--surface);
  }}
  .sevchip.sev-critical {{ border-color: #991b1b; color: #991b1b; }}
  .sevchip.sev-high {{ border-color: #b45309; color: #b45309; }}
  .sevchip.sev-medium {{ border-color: #92400e; color: #92400e; }}
  .sevchip.sev-low {{ border-color: #1e3a5f; color: #1e3a5f; }}
  .sevchip.sev-info {{ border-color: #4b5563; color: #4b5563; }}
  .finding {{
    border: 1px solid var(--line); border-left: 4px solid var(--navy);
    padding: 14px 16px; margin: 14px 0; background: #ffffff;
    break-inside: avoid; page-break-inside: avoid;
  }}
  .fhead {{ display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin: 0 0 10px; font-size: 15px; color: var(--navy); }}
  .fid {{ font: 700 12px "IBM Plex Mono", monospace; color: var(--muted); }}
  .sevtag {{
    font: 700 10.5px "IBM Plex Mono", monospace; padding: 2px 8px; border-radius: 3px;
    color: #ffffff; letter-spacing: .04em; text-transform: uppercase;
  }}
  .sevtag.sev-critical {{ background: #991b1b; }}
  .sevtag.sev-high {{ background: #c2410c; }}
  .sevtag.sev-medium {{ background: #b45309; }}
  .sevtag.sev-low {{ background: #1e3a5f; }}
  .sevtag.sev-info {{ background: #4b5563; }}
  .wcov-chips {{ margin: 8px 0 4px; }}
  .wcov-chip {{ display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 11px;
    font-weight: 600; margin-right: 6px; color: #fff; }}
  .wcov-chip.cov {{ background: #15803d; }}
  .wcov-chip.par {{ background: #b45309; }}
  .wcov-chip.blk {{ background: #6b7280; }}
  .wcov-chip.man {{ background: #9ca3af; }}
  .wcov-h {{ font-weight: 700; margin: 10px 0 2px; font-size: 12.5px; }}
  .wcov-list {{ margin: 2px 0 10px; padding-left: 18px; font-size: 12.5px; }}
  .wcov-list code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }}
  .exposed-list {{ margin: 8px 0 14px; padding: 10px 14px 10px 16px; list-style: none;
    border-left: 4px solid #991b1b; background: #fef2f2; }}
  .exposed-list li {{ margin: 3px 0; font-size: 12.5px; }}
  .access {{ font: 700 10px "IBM Plex Mono", monospace; padding: 1px 7px; border-radius: 3px;
    text-transform: uppercase; letter-spacing: .03em; white-space: nowrap; }}
  .access.open {{ background: #fff7ed; color: #c2410c; border: 1px solid #fed7aa; }}
  .access.gated {{ background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0; }}
  .access.other {{ color: var(--muted); border: 1px solid var(--line); }}
  .confpill {{
    margin-left: auto; font: 600 10.5px "IBM Plex Mono", monospace; padding: 2px 8px;
    border: 1px solid var(--line); border-radius: 3px; color: var(--muted); text-transform: uppercase;
  }}
  .repro {{ margin: 0; padding-left: 18px; }}
  .doc-footer {{
    margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--line);
    font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between;
  }}
  @media print {{
    body {{ background: #ffffff; }}
    main {{ max-width: none; padding: 0; }}
    .page-break {{ page-break-after: always; break-after: page; }}
    details.raw-json {{ display: none; }}
    a {{ color: #1e3a5f; text-decoration: none; }}
  }}
</style>
</head>
<body>
<main>
  <div class="doc-header">
    <span>BOUNTREX // SECURITY ASSESSMENT REPORT</span>
    <span>{classification} · {generated}</span>
  </div>
  {body}
  <details class="raw-json" style="margin-top:24px">
    <summary style="cursor:pointer;color:#4b5563;font-size:12px">Show Raw Machine-Readable Evidence (JSON)</summary>
    <pre style="margin-top:8px">{raw_json}</pre>
  </details>
  <div class="doc-footer">
    <span>Author: {author} · Authorized security testing only.</span>
    <span>Generated {generated}</span>
  </div>
</main>
</body>
</html>"""


# --------------------------------------------------------------------------- #
# Markdown Report
# --------------------------------------------------------------------------- #
def build_markdown_report(results: dict) -> str:
    ctx = build_report_context(results)
    counts = ctx["counts"]
    out: list[str] = []

    out.append(f"# {ctx['assessment_title']}\n")
    out.append(
        f"_Prepared by {ctx['author']} · {ctx['report_date']} · "
        f"{ctx['classification']} · For authorized security testing only._\n"
    )

    out.append("## Executive summary\n")
    out.append(ctx["posture"] + "\n")
    out.append(" · ".join(f"**{counts.get(s, 0)}** {s}" for s in _SEV_ORDER) + "\n")
    out.append(f"- **Target:** {ctx['target']} ({ctx['kind']})")
    if ctx["ips"]:
        out.append(f"- **Resolved IPs:** {', '.join(ctx['ips'])}")
    out.append(f"- **Assessment window:** {ctx['started']} -> {ctx['finished']} ({ctx['duration']}s)")
    out.append(f"- **Total findings:** {ctx['total_findings']}\n")

    surface = results.get("agentic_surface") or {}
    sroutes = surface.get("discovered_api_routes") or []
    sunauth = surface.get("unauthenticated_endpoints") or []
    if sroutes:
        def _spath(u: str) -> str:
            try:
                return urlsplit(str(u)).path or str(u)
            except Exception:
                return str(u)
        out.append("## Attack surface — discovered API endpoints\n")
        out.append(
            f"The agent confirmed **{len(sroutes)}** live endpoint(s) by probing generic "
            f"REST/API conventions, **{len(sunauth)}** of them reachable without authentication.\n"
        )
        if sunauth:
            out.append("**Unauthenticated endpoints (review for data exposure / access control):**\n")
            for r in sunauth[:30]:
                out.append(f"- `{_spath(r.get('url'))}` — HTTP {r.get('status', '')} ({r.get('content_type', '') or 'unknown'})")
            out.append("")
        out.append("| Endpoint | Status | Access | Content-Type |")
        out.append("| --- | --- | --- | --- |")
        for r in sroutes[:80]:
            access = "Auth-gated" if r.get("gated") else ("Open" if int(r.get("status") or 0) < 300 else "Responds")
            out.append(f"| `{_spath(r.get('url'))}` | {r.get('status', '')} | {access} | {r.get('content_type', '') or ''} |")
        out.append("")

    wstg_cov = results.get("wstg_coverage") or {}
    if wstg_cov.get("items"):
        wc = wstg_cov.get("counts", {})
        out.append("## WSTG methodology coverage\n")
        out.append(
            f"Of **{wstg_cov.get('total', 0)}** OWASP WSTG cases applicable to the discovered "
            f"surface, the agent tested **{wc.get('covered', 0)}** (partial {wc.get('partial', 0)}, "
            f"blocked {wc.get('blocked', 0)}, manual {wc.get('manual', 0)}). A case counts as tested "
            "only when a validator ran or a confirmed finding maps to it.\n"
        )
        _cov = [i for i in wstg_cov["items"] if i["status"] == "covered"]
        _blk = [i for i in wstg_cov["items"] if i["status"] == "blocked"]
        if _cov:
            out.append("**Tested:** " + ", ".join(f"{i['id']} {i['name']}" for i in _cov[:40]) + "\n")
        if _blk:
            out.append("**Blocked (needs a later-phase capability):** "
                       + ", ".join(f"{i['id']} ({i['reason']})" for i in _blk[:20]) + "\n")

    all_fs = ctx["vulns"] + ctx["infos"]
    if all_fs:
        out.append("## Findings\n")
        for f in all_fs:
            tag = f["severity"].upper()
            out.append(f"### [{tag}] {f['title']}")
            meta = [
                f"**ID:** {f['id']}",
                f"**Confidence:** {f['confidence']}",
                f"**Category:** {f['category']}",
            ]
            if f.get("wstg") or f.get("cwe"):
                ref = " · ".join(p for p in (
                    f.get("wstg", ""),
                    ", ".join(f"CWE-{c}" for c in f.get("cwe", [])),
                ) if p)
                meta.append(f"**WSTG / CWE:** {ref}")
            if f.get("cvss_score") is not None:
                meta.append(f"**CVSS {f['cvss_version']}:** {f['cvss_score']} (`{f['cvss_vector']}`)")
            if f.get("history_status") and f["history_status"] != "new":
                meta.append(f"**History:** {f['history_status']}")
            if f.get("cve") and f["cve"] not in ("multiple", "EOL"):
                meta.append(f"**CVE:** {f['cve']}")
            out.append(" · ".join(meta))
            if f.get("endpoint"):
                out.append(f"- **Affected:** {f['endpoint']}")
            if f.get("evidence"):
                out.append(f"- **Evidence:** {f['evidence']}")
            if f.get("description"):
                out.append(f"- **Description:** {f['description']}")
            if f.get("remediation"):
                out.append(f"- **Remediation:** {f['remediation']}")
            if f.get("reproduction_steps"):
                out.append("- **Manual reproduction:**")
                out.extend(f"  {i}. {step}" for i, step in enumerate(f["reproduction_steps"], 1))
            if f.get("request_evidence"):
                req = str(f["request_evidence"]).replace("`", "\\`")
                out.append(f"- **Request evidence:** `{req}`")
            if f.get("response_evidence"):
                resp = str(f["response_evidence"]).replace("`", "\\`")
                out.append(f"- **Response evidence:** `{resp}`")
            for u in f.get("references") or []:
                out.append(f"- **Reference:** {u}")
            out.append("")

    if ctx["roadmap"]:
        out.append("## Remediation Roadmap\n")
        for r in ctx["roadmap"]:
            out.append(f"- **{r['priority']}** · {r['finding_id']} ({r['severity']}) — {r['title']}: {r['action']}")
        out.append("")

    cl = (ctx.get("checklist") or {}).get("counts")
    if cl:
        out.append("## Methodology coverage\n")
        out.append(
            f"{cl.get('covered', 0)} covered · {cl.get('partial', 0)} partial · "
            f"{cl.get('manual', 0)} manual of {cl.get('total', 0)} checks.\n"
        )
    return "\n".join(out)
