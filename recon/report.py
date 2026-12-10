"""Report rendering — a minimal Markdown converter plus a standalone HTML report."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime


# --------------------------------------------------------------------------- #
# Tiny, safe Markdown -> HTML  (escapes first, then adds a small tag subset)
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
    # [label](http...) — only http/https links survive.
    text = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        r'<a href="\2" target="_blank" rel="noopener">\1</a>',
        text,
    )
    return text


# --------------------------------------------------------------------------- #
# Standalone HTML report
# --------------------------------------------------------------------------- #
def build_html_report(results: dict) -> str:
    t = results.get("target", "target")
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ai = results.get("ai", {}) or {}
    ai_html = md_to_html(ai.get("markdown", "")) if ai.get("markdown") else (
        f'<p class="muted">AI analysis unavailable: {html.escape(str(ai.get("error") or "not run"))}</p>'
    )

    sections = [
        _exec_summary_section(results),
        _findings_section(results),
        _overview_section(results),
        _ai_section(ai_html, ai.get("provider"), ai.get("model")),
        _dns_section(results),
        _subdomains_section(results),
        _network_section(results),
        _http_section(results),
        _tls_section(results),
        _dorks_section(results),
    ]
    body = "\n".join(s for s in sections if s)

    raw = html.escape(json.dumps(results, indent=2, default=str))
    return _REPORT_TMPL.format(
        target=html.escape(t), generated=generated, body=body, raw_json=raw
    )


def _card(title: str, inner: str) -> str:
    return f'<section class="card"><h2>{html.escape(title)}</h2>{inner}</section>'


def _kv(pairs) -> str:
    rows = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td>{_fmt(v)}</td></tr>"
        for k, v in pairs if v not in (None, "", [], {})
    )
    return f"<table class='kv'>{rows}</table>" if rows else "<p class='muted'>No data.</p>"


def _fmt(v) -> str:
    if isinstance(v, (list, tuple)):
        return "<br>".join(html.escape(str(x)) for x in v)
    if isinstance(v, dict):
        return "<br>".join(f"{html.escape(str(k))}: {html.escape(str(val))}" for k, val in v.items())
    return html.escape(str(v))


_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _posture_line(counts: dict, total: int) -> str:
    """One factual sentence derived from the counts — never a fabricated verdict."""
    crit, high = counts.get("critical", 0), counts.get("high", 0)
    med = counts.get("medium", 0)
    if crit:
        return (f"{crit} critical and {high} high-severity finding(s) require prompt "
                f"remediation.")
    if high:
        return f"{high} high-severity finding(s) should be prioritised for remediation."
    if med:
        return f"No critical/high issues; {med} medium-severity item(s) warrant attention."
    if total:
        return "Only low-severity or informational hardening items were identified."
    return "No findings were produced from the evidence collected in this scan."


def _exec_summary_section(r: dict) -> str:
    a = r.get("assessment") or {}
    counts = a.get("counts") or {}
    conf = a.get("confidence_counts") or {}
    status = a.get("status_counts") or {}
    total = a.get("total", 0)
    res = r.get("resolution", {}) or {}

    chips = "".join(
        f'<span class="sevchip sev-{s}">{counts.get(s, 0)} {s}</span>'
        for s in _SEV_ORDER
    )
    bar = f'<div class="sevbar">{chips}</div>'
    posture = f'<p class="posture">{html.escape(_posture_line(counts, total))}</p>'

    conf_bits = ", ".join(f"{conf.get(k, 0)} {k.replace('-', ' ')}"
                          for k in ("confirmed", "high", "needs-validation", "informational")
                          if conf.get(k))
    hist_bits = ", ".join(f"{status.get(k, 0)} {k}" for k in ("new", "recurring", "changed", "resolved")
                          if status.get(k))
    meta = _kv([
        ("Target", r.get("target")),
        ("Type", r.get("kind")),
        ("Resolved IPs", res.get("ips")),
        ("Scan window", f"{r.get('started', '?')} → {r.get('finished', '?')} "
                        f"({r.get('duration', 0)}s)"),
        ("Total findings", total),
        ("Confidence", conf_bits or "—"),
        ("History", hist_bits or "first scan of this target"),
    ])
    return _card("Executive summary", posture + bar + meta)


def _finding_block(f: dict) -> str:
    sev = f.get("severity", "info")
    cve = f.get("cve")
    head = (f'<h3 class="fhead"><span class="sevtag sev-{html.escape(sev)}">'
            f'{html.escape(sev.upper())}</span> {html.escape(f.get("title", "Finding"))}'
            f'<span class="confpill">{html.escape(f.get("confidence", ""))}</span>')
    if f.get("status") and f["status"] != "new":
        head += f'<span class="statpill">{html.escape(f["status"])}</span>'
    if cve and cve not in ("multiple", "EOL"):
        head += f'<span class="cvepill">{html.escape(str(cve))}</span>'
    head += "</h3>"
    refs = f.get("references") or []
    ref_html = "<br>".join(
        f'<a href="{html.escape(u)}" target="_blank" rel="noopener">{html.escape(u)}</a>'
        for u in refs) if refs else None
    body = _kv([
        ("Category", f.get("category")),
        ("Affected", f.get("endpoint") or f.get("asset")),
        ("Evidence", f.get("evidence")),
        ("Description", f.get("description")),
        ("Remediation", f.get("remediation")),
        ("First seen", f.get("first_seen")),
        ("References", ref_html),
    ])
    return f'<div class="finding">{head}{body}</div>'


def _findings_section(r: dict) -> str:
    a = r.get("assessment") or {}
    fs = a.get("findings") or []
    if not fs:
        return ""
    fs = sorted(fs, key=lambda f: _SEV_ORDER.index(f.get("severity", "info"))
                if f.get("severity") in _SEV_ORDER else 99)
    inner = "".join(_finding_block(f) for f in fs)
    return _card(f"Findings ({len(fs)})", inner)


def _overview_section(r: dict) -> str:
    res = r.get("resolution", {})
    return _card("Target overview", _kv([
        ("Target", r.get("target")),
        ("Type", r.get("kind")),
        ("Registered domain", r.get("registered_domain")),
        ("Resolved IPs", res.get("ips")),
        ("Scan started", r.get("started")),
        ("Duration", f"{r.get('duration', 0)}s"),
        ("Mode", "Passive + Active" if r.get("active") else "Passive only"),
    ]))


def _ai_section(ai_html: str, provider=None, model=None) -> str:
    who = (str(provider).title() if provider else "AI")
    if model:
        who += f" · {html.escape(str(model))}"
    return f'<section class="card ai"><h2>🧠 AI Analyst ({who})</h2><div class="md">{ai_html}</div></section>'


def _dns_section(r: dict) -> str:
    dns = r.get("dns", {})
    recs = dns.get("records", {})
    email = dns.get("email_security", {})
    whois = r.get("whois", {}).get("data", {})
    inner = "<h3>DNS records</h3>" + _kv(sorted(recs.items()))
    inner += "<h3>Email security</h3>" + _kv([
        ("SPF", email.get("spf") or ("present" if email.get("has_spf") else "MISSING")),
        ("DMARC", email.get("dmarc") or "MISSING"),
    ])
    if whois:
        inner += "<h3>WHOIS</h3>" + _kv(whois.items())
    return _card("DNS & WHOIS", inner)


def _subdomains_section(r: dict) -> str:
    sub = r.get("subdomains", {})
    names = sub.get("subdomains", [])
    if not names:
        return ""
    prov = sub.get("provenance", {})
    rows = "".join(
        f"<tr><td>{html.escape(n)}</td><td class='muted'>{html.escape(', '.join(prov.get(n, [])))}</td></tr>"
        for n in names
    )
    return _card(
        f"Subdomains ({len(names)})",
        f"<table class='list'><thead><tr><th>Host</th><th>Source</th></tr></thead><tbody>{rows}</tbody></table>",
    )


def _network_section(r: dict) -> str:
    geo = r.get("asn_geo", {})
    ports = r.get("ports", {})
    if not geo and not ports:
        return ""
    inner = ""
    for ip, info in geo.items():
        inner += f"<h3>{html.escape(ip)}</h3>" + _kv([
            ("Reverse DNS", info.get("reverse_dns") or info.get("reverse")),
            ("ASN", info.get("asn")),
            ("Org", info.get("org")),
            ("ISP", info.get("isp")),
            ("Location", ", ".join(filter(None, [info.get("city"), info.get("region"), info.get("country")]))),
            ("Hosting", info.get("hosting")),
        ])
        plist = ports.get(ip, [])
        if plist:
            prows = "".join(
                f"<tr><td>{p['port']}</td><td>{html.escape(p['service'])}</td><td class='muted'>{html.escape(p.get('banner',''))}</td></tr>"
                for p in plist
            )
            inner += f"<table class='list'><thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>{prows}</tbody></table>"
    return _card("Network / hosting", inner)


def _http_section(r: dict) -> str:
    http = r.get("http", [])
    if not http:
        return ""
    inner = ""
    for h in http:
        if h.get("error"):
            inner += f"<h3>{html.escape(h.get('url',''))}</h3><p class='bad'>{html.escape(h['error'])}</p>"
            continue
        inner += f"<h3>{html.escape(h.get('url',''))} → {h.get('status')}</h3>"
        inner += _kv([
            ("Final URL", h.get("final_url")),
            ("Server", h.get("server")),
            ("Title", h.get("title")),
            ("Technologies", h.get("technologies")),
            ("CORS", h.get("interesting_headers", {}).get("access-control-allow-origin")),
        ])
        missing = h.get("security_headers", {}).get("missing", [])
        if missing:
            inner += "<p class='bad'>Missing security headers: " + html.escape(", ".join(missing)) + "</p>"
        cookies = h.get("set_cookie_flags", [])
        if cookies:
            inner += "<p class='warn'>Cookie issues: " + html.escape("; ".join(cookies)) + "</p>"
    return _card("HTTP fingerprint", inner)


def _tls_section(r: dict) -> str:
    tls = r.get("tls", {})
    if not tls:
        return ""
    if tls.get("error"):
        return _card("TLS certificate", f"<p class='bad'>{html.escape(tls['error'])}</p>")
    pairs = [
        ("Subject", tls.get("subject")),
        ("Issuer", tls.get("issuer")),
        ("Valid from", tls.get("not_before")),
        ("Valid until", tls.get("not_after")),
        ("Days until expiry", tls.get("days_until_expiry")),
        ("Expired", "YES" if tls.get("expired") else "no"),
        ("TLS version", tls.get("tls_version")),
        ("Cipher", tls.get("cipher")),
        ("SAN", tls.get("san")),
    ]
    return _card("TLS certificate", _kv(pairs))


def _dorks_section(r: dict) -> str:
    dorks = r.get("dorks", [])
    if not dorks:
        return ""
    inner = ""
    for cat in dorks:
        rows = "".join(
            f'<tr><td>{html.escape(d["label"])}</td>'
            f'<td><code>{html.escape(d["query"])}</code></td>'
            f'<td><a href="{html.escape(d["url"])}" target="_blank" rel="noopener">search ↗</a></td></tr>'
            for d in cat["dorks"]
        )
        inner += f"<h3>{html.escape(cat['category'])}</h3><table class='list'><tbody>{rows}</tbody></table>"
    return _card("Google dorks", inner)


_REPORT_TMPL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ReconMaster report — {target}</title>
<style>
:root{{color-scheme:dark;--bg:#0a0e17;--panel:#121a28;--line:#243348;--cyan:#4fd1e5;--green:#5ef0a8;--amber:#f4c15d;--red:#ff6b6b;--muted:#8ba0b8;--text:#e6f0fb}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 ui-sans-serif,system-ui,Segoe UI,sans-serif}}
main{{max-width:1040px;margin:auto;padding:36px 20px}}
header{{border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:24px}}
h1{{margin:0;font:800 26px ui-monospace,monospace;letter-spacing:.04em}}h1 span{{color:var(--cyan)}}
.sub{{color:var(--muted);font-size:13px;margin-top:6px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin-bottom:18px}}
.card h2{{margin:0 0 14px;font-size:15px;text-transform:uppercase;letter-spacing:.1em;color:var(--cyan)}}
.card h3{{margin:18px 0 8px;font-size:13px;color:var(--green);letter-spacing:.04em}}
table{{width:100%;border-collapse:collapse;font-size:13.5px}}
table.kv th{{text-align:left;color:var(--muted);font-weight:600;width:200px;vertical-align:top;padding:5px 10px 5px 0}}
table.kv td{{padding:5px 0;vertical-align:top}}
table.list th{{text-align:left;color:var(--muted);border-bottom:1px solid var(--line);padding:7px 8px}}
table.list td{{padding:7px 8px;border-bottom:1px solid #1a2534;vertical-align:top;font:13px ui-monospace,monospace}}
code{{background:#0a1220;border:1px solid var(--line);border-radius:5px;padding:1px 6px;font-size:12.5px;color:var(--amber)}}
a{{color:var(--cyan)}}.muted{{color:var(--muted)}}.bad{{color:var(--red)}}.warn{{color:var(--amber)}}
.ai .md h2{{color:var(--green);text-transform:none;letter-spacing:0;font-size:18px;border-top:1px solid var(--line);padding-top:14px;margin-top:20px}}
.ai .md h2:first-child{{border:0;padding:0;margin-top:0}}.ai .md li{{margin:4px 0}}.ai .md code{{color:var(--cyan)}}
pre{{background:#0a1220;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto}}
details{{margin-top:8px}}summary{{cursor:pointer;color:var(--muted)}}
.disc{{color:var(--amber);font-size:12px;margin-top:26px;border-top:1px solid var(--line);padding-top:14px}}
.posture{{font-size:15px;margin:0 0 14px;color:var(--text)}}
.sevbar{{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}}
.sevchip{{font:600 12px ui-monospace,monospace;padding:4px 10px;border-radius:999px;border:1px solid var(--line);color:var(--muted);text-transform:capitalize}}
.sevchip.sev-critical{{color:#ff7b7b;border-color:#ff7b7b}}
.sevchip.sev-high{{color:var(--red);border-color:var(--red)}}
.sevchip.sev-medium{{color:var(--amber);border-color:var(--amber)}}
.sevchip.sev-low{{color:var(--green);border-color:var(--green)}}
.finding{{border:1px solid var(--line);border-left:3px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}}
.fhead{{display:flex;align-items:center;flex-wrap:wrap;gap:10px;margin:0 0 10px;color:var(--text);font-size:14px}}
.sevtag{{font:700 10px ui-monospace,monospace;padding:2px 8px;border-radius:5px;letter-spacing:.05em}}
.sevtag.sev-critical{{background:#ff7b7b;color:#160808}}.sevtag.sev-high{{background:var(--red);color:#160808}}
.sevtag.sev-medium{{background:var(--amber);color:#1a1405}}.sevtag.sev-low{{background:var(--green);color:#06160e}}
.sevtag.sev-info{{background:var(--line);color:var(--muted)}}
.confpill,.statpill,.cvepill{{font:600 10px ui-monospace,monospace;padding:2px 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted);text-transform:uppercase}}
.cvepill{{color:var(--cyan);border-color:var(--cyan)}}.statpill{{color:var(--amber);border-color:var(--amber)}}
@media print{{
  :root{{color-scheme:light}}
  body{{background:#fff;color:#111}}
  .card{{background:#fff;border:1px solid #ccc;break-inside:avoid;page-break-inside:avoid}}
  .card h2{{color:#b02020}}.card h3{{color:#111}}
  .finding{{break-inside:avoid;page-break-inside:avoid;border-color:#ccc}}
  code,pre{{background:#f4f4f4;border-color:#ddd;color:#a0300a}}
  a{{color:#1a4fb0}}.muted{{color:#555}}table.kv th{{color:#555}}
  details{{display:none}}
  header{{border-color:#ccc}}
}}
</style></head><body><main>
<header><h1>RECON<span>MASTER</span> // report</h1>
<div class="sub">Target: <b>{target}</b> · generated {generated}</div></header>
{body}
<section class="card"><h2>Raw JSON</h2><details><summary>Show full machine-readable results</summary>
<pre>{raw_json}</pre></details></section>
<p class="disc">⚠ For authorized security testing only. Verify you have explicit permission to test this target.</p>
</main></body></html>"""


# --------------------------------------------------------------------------- #
# Markdown report — evidence-driven, portable, diff-friendly
# --------------------------------------------------------------------------- #
def build_markdown_report(results: dict) -> str:
    r = results
    a = r.get("assessment") or {}
    counts = a.get("counts") or {}
    total = a.get("total", 0)
    res = r.get("resolution", {}) or {}
    out: list[str] = []
    out.append(f"# ReconMaster report — {r.get('target', 'target')}\n")
    out.append(f"_Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · "
               f"for authorized security testing only._\n")

    out.append("## Executive summary\n")
    out.append(_posture_line(counts, total) + "\n")
    sev_line = " · ".join(f"**{counts.get(s, 0)}** {s}" for s in _SEV_ORDER)
    out.append(sev_line + "\n")
    out.append(f"- **Target:** {r.get('target')} ({r.get('kind')})")
    if res.get("ips"):
        out.append(f"- **Resolved IPs:** {', '.join(res['ips'])}")
    out.append(f"- **Scan window:** {r.get('started', '?')} → {r.get('finished', '?')} "
               f"({r.get('duration', 0)}s)")
    out.append(f"- **Total findings:** {total}\n")

    fs = a.get("findings") or []
    if fs:
        fs = sorted(fs, key=lambda f: _SEV_ORDER.index(f.get("severity", "info"))
                    if f.get("severity") in _SEV_ORDER else 99)
        out.append("## Findings\n")
        for f in fs:
            cve = f.get("cve")
            tag = f.get("severity", "info").upper()
            out.append(f"### [{tag}] {f.get('title', 'Finding')}")
            meta = [f"**Confidence:** {f.get('confidence', '')}",
                    f"**Category:** {f.get('category', '')}"]
            if f.get("status") and f["status"] != "new":
                meta.append(f"**History:** {f['status']}")
            if cve and cve not in ("multiple", "EOL"):
                meta.append(f"**CVE:** {cve}")
            out.append(" · ".join(meta))
            if f.get("endpoint") or f.get("asset"):
                out.append(f"- **Affected:** {f.get('endpoint') or f.get('asset')}")
            if f.get("evidence"):
                out.append(f"- **Evidence:** {f['evidence']}")
            if f.get("description"):
                out.append(f"- **Description:** {f['description']}")
            if f.get("remediation"):
                out.append(f"- **Remediation:** {f['remediation']}")
            for u in (f.get("references") or []):
                out.append(f"- **Reference:** {u}")
            out.append("")

    cl = (r.get("checklist") or {}).get("counts")
    if cl:
        out.append("## Methodology coverage\n")
        out.append(f"{cl.get('covered', 0)} covered · {cl.get('partial', 0)} partial · "
                   f"{cl.get('manual', 0)} manual of {cl.get('total', 0)} checks.\n")
    return "\n".join(out)
