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
</style></head><body><main>
<header><h1>RECON<span>MASTER</span> // report</h1>
<div class="sub">Target: <b>{target}</b> · generated {generated}</div></header>
{body}
<section class="card"><h2>Raw JSON</h2><details><summary>Show full machine-readable results</summary>
<pre>{raw_json}</pre></details></section>
<p class="disc">⚠ For authorized security testing only. Verify you have explicit permission to test this target.</p>
</main></body></html>"""
