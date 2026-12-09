"""Deliverables — build the recon inventory CSVs and a prioritisation summary.

Checklist phase 9 (#85-94) plus the per-phase "record ..." items (#16, #33, #42,
#55, #57). This turns the live scan results into the five inventory CSVs the
checklist asks for, and a correlation/prioritisation summary (#80-87).

SECURITY: secret *values* are never written to a deliverable. Where a secret was
found, the CSV records its type, location and that the value was redacted — never
the value itself.
"""

from __future__ import annotations

import csv
import io
from urllib.parse import urlparse

# Environment hints for the subdomain "Environment Guess" column (#15).
_ENV_HINTS = ["dev", "staging", "stage", "test", "qa", "uat", "preprod", "pre-prod",
              "sandbox", "demo", "admin", "api", "internal", "intranet", "old",
              "legacy", "beta", "jenkins", "gitlab", "vpn", "mail"]

_SEV_SENSITIVITY = {"critical": "Critical", "high": "High", "medium": "Medium",
                    "low": "Low", "info": "Info"}


def _env_guess(host: str) -> str:
    low = host.lower()
    hits = [h for h in _ENV_HINTS if h in low]
    return "/".join(dict.fromkeys(hits)) if hits else "production?"


def _csv(header: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow(["" if c is None else str(c) for c in r])
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Individual inventories
# --------------------------------------------------------------------------- #
def _asset_rows(r: dict) -> list[list]:
    rows = []
    host = r.get("target", "")
    ips = (r.get("resolution", {}) or {}).get("ips", [])
    geo = r.get("asn_geo", {}) or {}
    hosting = ""
    if ips and geo.get(ips[0]):
        g = geo[ips[0]]
        hosting = g.get("org") or g.get("asname") or g.get("isp") or ""
    tls = r.get("tls", {}) or {}
    tls_note = tls.get("issuer", "") if not tls.get("error") else "invalid/err"
    for h in r.get("http", []) or []:
        if h.get("error"):
            continue
        techs = ", ".join(h.get("technologies", []) or [])
        rows.append([
            host, "web", host, h.get("final_url") or h.get("url"),
            ", ".join(ips[:3]), techs, hosting, h.get("status", ""),
            tls_note, "active-probe", "http-fingerprint", "in-scope?",
            "High", h.get("title", ""),
        ])
    if not rows and host:
        rows.append([host, "host", host, "", ", ".join(ips[:3]), "", hosting,
                     "", tls_note, "resolution", "dns", "in-scope?", "Medium", ""])
    return rows


def _subdomain_rows(r: dict) -> list[list]:
    rows = []
    sub = r.get("subdomains", {}) or {}
    root = r.get("registered_domain") or r.get("target", "")
    prov = sub.get("provenance", {}) or {}
    for name in sub.get("subdomains", []) or []:
        rows.append([
            name, root, "", "", "", "", "", _env_guess(name),
            ", ".join(prov.get(name, [])) or "passive", "in-scope?", "Medium", "",
        ])
    return rows


def _technology_rows(r: dict) -> list[list]:
    rows, seen = [], set()
    host = r.get("target", "")
    for h in r.get("http", []) or []:
        asset = h.get("final_url") or h.get("url") or host
        for tech in h.get("technologies", []) or []:
            key = (asset, tech)
            if key in seen:
                continue
            seen.add(key)
            rows.append([asset, tech, tech, "", "HTTP response", "fingerprint",
                         "Medium", "version/CVE review", "retire.js / version check"])
        if h.get("server"):
            key = (asset, h["server"])
            if key not in seen:
                seen.add(key)
                rows.append([asset, h["server"], "web server", "", "Server header",
                             "header", "High", "known-CVE review", "version check"])
    for lib in (r.get("jsanalyze", {}) or {}).get("vulnerable_libs", []) or []:
        rows.append([lib.get("url", host), lib.get("library"), "JS library",
                     lib.get("version"), lib.get("note"), "retire.js-style",
                     "High", lib.get("note"), f"confirm, upgrade >= {lib.get('fixed_in')}"])
    return rows


def _endpoint_rows(r: dict) -> list[list]:
    rows, seen = [], set()
    ui = r.get("url_intel", {}) or {}
    cats = ui.get("categories", {}) or {}
    # bucket -> likely test focus / priority
    prio = {"sqli": "High", "xss": "High", "ssti": "High", "ssrf": "High",
            "lfi": "High", "redirect": "Medium"}
    for bucket, items in cats.items():
        for it in items:
            url = it.get("url") if isinstance(it, dict) else it
            if not url or url in seen:
                continue
            seen.add(url)
            p = urlparse(url)
            params = ", ".join(sorted({k.split("=")[0] for k in (p.query or "").split("&") if k}))
            rows.append([url, p.hostname or "", "GET", p.path, params, "query",
                         "", "unknown", "", bucket, "url-intel", "wayback/alive",
                         "Medium", prio.get(bucket, "Low")])
    for url in ui.get("admin_login", []) or []:
        if url in seen:
            continue
        seen.add(url)
        p = urlparse(url)
        rows.append([url, p.hostname or "", "GET", p.path, "", "", "", "yes?",
                     "admin/login", "auth", "url-intel", "path match", "High", "High"])
    for ep in (r.get("jsanalyze", {}) or {}).get("endpoints", []) or []:
        if ep in seen:
            continue
        seen.add(ep)
        rows.append([ep, "", "GET", ep, "", "", "", "unknown", "", "js-derived",
                     "js-analyzer", "extracted from JS", "Low", "Medium"])
    # HTML form endpoints with discovered parameters (#54)
    for e in (r.get("params", {}) or {}).get("endpoints", []) or []:
        if e.get("source") != "form":
            continue
        url = e.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        rows.append([url, e.get("host", ""), e.get("method", "GET"), e.get("path", ""),
                     ", ".join(e.get("params", [])), "form/body", "", "unknown", "",
                     "form", "html-form", "parsed <form>", "Medium", "Medium"])
    return rows


def _exposure_rows(r: dict) -> list[list]:
    rows = []
    host = r.get("target", "")
    ja = r.get("jsanalyze", {}) or {}
    # Secrets — VALUE REDACTED on purpose; only type + location recorded.
    for s in ja.get("secrets", []) or []:
        rows.append([
            s.get("url", host), "Secret in JavaScript", s.get("type"),
            s.get("url", ""), f"{s.get('type')} pattern matched (value redacted)",
            _SEV_SENSITIVITY.get(s.get("severity"), "Medium"),
            "unvalidated", "High" if s.get("confidence") == "high" else "Low",
            "Manually confirm out-of-band; rotate if live",
        ])
    for lib in ja.get("vulnerable_libs", []) or []:
        rows.append([
            lib.get("url", host), "Vulnerable JS library",
            f"{lib.get('library')} {lib.get('version')}", lib.get("url", ""),
            lib.get("note"), _SEV_SENSITIVITY.get(lib.get("severity"), "Medium"),
            "unvalidated", "Medium", f"Upgrade to >= {lib.get('fixed_in')}",
        ])
    # Missing security headers
    for h in r.get("http", []) or []:
        miss = (h.get("security_headers", {}) or {}).get("missing", []) or []
        if miss:
            rows.append([h.get("url", host), "Missing security headers",
                         ", ".join(miss), h.get("final_url") or h.get("url", ""),
                         f"{len(miss)} header(s) absent", "Low", "confirmed",
                         "High", "Add the missing response headers"])
    # robots disallowed paths (information disclosure lead)
    dis = (r.get("robots", {}) or {}).get("disallowed", []) or []
    if dis:
        rows.append([host, "robots.txt disallowed paths", f"{len(dis)} path(s)",
                     "", "; ".join(dis[:20]), "Info", "confirmed", "Medium",
                     "Review disallowed paths for sensitive endpoints"])
    # security.txt / well-known
    wk = r.get("wellknown", {}) or {}
    if wk.get("security_txt"):
        rows.append([host, "security.txt present", "/.well-known/security.txt",
                     wk.get("security_txt_url", ""), "disclosure contact found",
                     "Info", "confirmed", "High", "Use for coordinated disclosure"])
    # content / sensitive-file discovery (VALUES never written for secret-bearing files)
    cont = r.get("content", {}) or {}
    for f in cont.get("findings", []) or []:
        rows.append([f.get("url", host), f.get("category", "Exposed file"),
                     f.get("path", ""), f.get("url", ""), f.get("evidence", ""),
                     _SEV_SENSITIVITY.get(f.get("severity"), "Medium"),
                     f.get("confidence", "needs validation"),
                     "High" if f.get("severity") in ("critical", "high") else "Medium",
                     f.get("remediation", "")])
    for sm in cont.get("source_maps", []) or []:
        rows.append([sm.get("js", host), "Source map exposure", sm.get("map", ""),
                     sm.get("map", ""), sm.get("evidence", "source map exposed"), "Medium",
                     sm.get("confidence", "confirmed"), "Medium",
                     "Remove .map files or restrict them in production"])
    # nuclei / dalfox / oob from the Docker tools
    tools = r.get("tools", {}) or {}
    for f in tools.get("nuclei", []) or []:
        info = f.get("info", {}) if isinstance(f, dict) else {}
        rows.append([host, "nuclei finding",
                     f.get("template-id") or info.get("name", "template"),
                     f.get("matched-at") or f.get("host", ""), info.get("name", ""),
                     _SEV_SENSITIVITY.get((f.get("severity") or info.get("severity") or "info").lower(), "Info"),
                     "tool-reported", "Medium", "Manually verify"])
    return rows


# --------------------------------------------------------------------------- #
# Correlation / prioritisation (#80-87)
# --------------------------------------------------------------------------- #
def prioritise(r: dict) -> list[dict]:
    """Rank the highest-value follow-up surfaces from everything collected."""
    out = []

    def add(priority, surface, why, where=""):
        out.append({"priority": priority, "surface": surface, "why": why, "where": where})

    sev = r.get("severity_summary", {}) or {}
    counts = sev.get("counts", {}) or {}
    if counts.get("critical") or counts.get("high"):
        add("High", "Confirmed high/critical findings",
            f"{counts.get('critical',0)} critical + {counts.get('high',0)} high in the severity roll-up")
    ja = r.get("jsanalyze", {}) or {}
    hi_secrets = [s for s in ja.get("secrets", []) if s.get("severity") in ("critical", "high")]
    if hi_secrets:
        add("High", "Exposed secrets in JS",
            f"{len(hi_secrets)} high/critical secret(s) to confirm out-of-band (never reuse the value)")
    if ja.get("vulnerable_libs"):
        add("Medium", "Outdated JS libraries",
            f"{len(ja['vulnerable_libs'])} library version(s) with known CVEs")
    ui = r.get("url_intel", {}) or {}
    cats = ui.get("categories", {}) or {}
    for b in ("sqli", "ssrf", "ssti", "xss", "lfi"):
        n = len(cats.get(b, []) or [])
        if n:
            add("High" if b in ("sqli", "ssrf", "ssti") else "Medium",
                f"{b.upper()} candidate parameters", f"{n} parameterised URL(s) in the {b} bucket")
    if ui.get("admin_login"):
        add("High", "Admin / login surfaces",
            f"{len(ui['admin_login'])} authentication endpoint(s) discovered")
    cont = r.get("content", {}) or {}
    hi_files = [f for f in (cont.get("findings", []) or []) if f.get("severity") in ("critical", "high")]
    if hi_files:
        cats = ", ".join(sorted({f.get("category", "file") for f in hi_files}))
        add("High", "Exposed sensitive files",
            f"{len(hi_files)} high/critical exposure(s): {cats[:120]}")
    if cont.get("source_maps"):
        add("Medium", "Exposed source maps",
            f"{len(cont['source_maps'])} .map file(s) — original source recoverable")
    prm = r.get("params", {}) or {}
    if (prm.get("counts", {}) or {}).get("unique_params"):
        add("Low", "Parameter attack surface",
            f"{prm['counts']['unique_params']} unique parameter(s) across "
            f"{prm['counts']['endpoints']} endpoint(s) for fuzzing")
    sub = r.get("subdomains", {}) or {}
    envs = [s for s in sub.get("subdomains", []) if _env_guess(s) != "production?"]
    if envs:
        add("Medium", "Non-production subdomains",
            f"{len(envs)} dev/staging/test/admin-style host(s) to review for weaker controls")
    miss = sum(len((h.get("security_headers", {}) or {}).get("missing", [])) for h in r.get("http", []) or [])
    if miss:
        add("Low", "Missing security headers", f"{miss} absent header(s) across probed endpoints")
    order = {"High": 3, "Medium": 2, "Low": 1}
    out.sort(key=lambda x: -order.get(x["priority"], 0))
    return out


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
INVENTORIES = {
    "asset": (["Asset", "Asset Type", "Hostname", "URL", "IP Address", "Technology",
               "Hosting/CDN", "HTTP Status", "TLS", "Discovery Method",
               "Discovery Source", "Scope Status", "Confidence", "Notes"], _asset_rows),
    "subdomain": (["Subdomain", "Root Domain", "DNS Records", "IP Address", "CNAME",
                   "HTTP Status", "Technology", "Environment Guess", "Discovery Source",
                   "Scope Status", "Confidence", "Notes"], _subdomain_rows),
    "technology": (["Asset", "Technology", "Component", "Version", "Evidence",
                    "Detection Method", "Confidence", "Potential Security Relevance",
                    "Follow-up Test"], _technology_rows),
    "endpoint": (["URL", "Hostname", "HTTP Method", "Endpoint Path", "Parameter Names",
                  "Parameter Locations", "Content Type", "Authentication Required",
                  "Observed Role", "Endpoint Category", "Discovery Source", "Evidence",
                  "Confidence", "Testing Priority"], _endpoint_rows),
    "exposure": (["Asset", "Exposure Type", "Resource", "URL", "Evidence", "Sensitivity",
                  "Validation Status", "Confidence", "Recommended Follow-up"], _exposure_rows),
}


def build_csv(name: str, results: dict) -> str:
    """Return one inventory CSV as text, or '' for an unknown name."""
    if name not in INVENTORIES:
        return ""
    header, fn = INVENTORIES[name]
    return _csv(header, fn(results))


def summary(results: dict) -> dict:
    """Counts + prioritised surfaces for the Overview, and per-inventory row counts."""
    counts = {name: len(fn(results)) for name, (hdr, fn) in INVENTORIES.items()}
    return {"inventory_counts": counts, "priorities": prioritise(results)}
