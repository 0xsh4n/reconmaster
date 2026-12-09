"""Evidence-driven vulnerability findings pipeline (PROMPT 10).

This does not run new probes — it consolidates the signals the recon modules
already collected (HTTP/headers/CORS/cookies, TLS, content/file exposure, JS
secrets & library CVEs, open services, nuclei/dalfox/OOB) into one normalised
finding set with:

  * a stable **fingerprint** per finding (so history diffing works across scans),
  * a **confidence** level — confirmed / high / needs-validation / informational,
  * **evidence**, **description**, **remediation** and references,
  * version-aware **CVE correlation** (only when a version is observed and in range
    — never from a product name alone).

Findings are deduplicated by fingerprint. History status (new / recurring /
changed / resolved) is assigned later by [[findings_store]] against prior scans.
"""

from __future__ import annotations

import hashlib
import re

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_RANK = {"confirmed": 3, "high": 2, "needs-validation": 1, "informational": 0}


def _fp(category: str, asset: str, endpoint: str, token: str = "") -> str:
    raw = "|".join([category, asset or "", endpoint or "", token or ""]).lower()
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _norm_sev(s: str) -> str:
    s = (s or "info").lower()
    return s if s in SEV_RANK else "info"


def _ver_tuple(v: str):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:4]) or (0,)


def _lt(a: str, b: str) -> bool:
    ta, tb = _ver_tuple(a), _ver_tuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta)); tb += (0,) * (n - len(tb))
    return ta < tb


# server/tech → CVE rules. Only fire when a version is observed AND in range.
# (fixed_at is the first non-vulnerable version; vuln when observed < fixed_at.)
_CVE_RULES = [
    # product regex,       min_incl, fixed_at, cve,               severity, note
    (r"Apache(?:/| )",     "2.4.49", "2.4.51", "CVE-2021-41773 / CVE-2021-42013",
     "critical", "Path traversal / RCE in Apache httpd 2.4.49-2.4.50 (config-dependent)"),
    (r"OpenSSH",           "0",      "7.7",    "CVE-2018-15473",
     "medium", "Username enumeration in OpenSSH < 7.7"),
    (r"nginx(?:/| )",      "0",      "1.21.0", "multiple",
     "low", "nginx < 1.21.0 — several resolver/HTTP/2 fixes; confirm exact CVE applicability"),
    (r"PHP(?:/| )",        "0",      "7.4.0",  "EOL",
     "low", "PHP < 7.4 is end-of-life and unsupported"),
]

# risky exposed services (open port -> (label, severity))
_RISKY_PORTS = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 139: ("NetBIOS", "medium"),
    445: ("SMB", "medium"), 1433: ("MSSQL", "medium"), 1521: ("Oracle DB", "medium"),
    3306: ("MySQL", "medium"), 3389: ("RDP", "medium"), 5432: ("PostgreSQL", "medium"),
    5900: ("VNC", "medium"), 6379: ("Redis", "high"), 9200: ("Elasticsearch", "high"),
    11211: ("Memcached", "high"), 27017: ("MongoDB", "high"), 2375: ("Docker API", "high"),
}

_REMEDIATION = {
    "Security headers": "Add the missing response headers (CSP, HSTS, X-Content-Type-Options, etc.).",
    "CORS": "Reflect only an allow-list of trusted origins; never combine a reflected origin with credentials.",
    "Cookie": "Set Secure, HttpOnly and SameSite on session cookies.",
    "TLS": "Serve TLS 1.2+ with modern ciphers; renew certificates before expiry; match the hostname.",
    "Exposed service": "Restrict the service to trusted networks; require authentication; do not expose datastores publicly.",
    "Open redirect": "Validate/allow-list redirect targets; do not reflect user-supplied URLs.",
    "Outdated software": "Upgrade to a supported, patched version and re-test.",
}


def build(results: dict) -> dict:
    out: list[dict] = []
    asset = results.get("target", "")

    def add(category, title, severity, confidence, endpoint, evidence,
            description="", remediation="", references=None, cve=None, source="", token=""):
        sev = _norm_sev(severity)
        out.append({
            "fingerprint": _fp(category, asset, endpoint, token or title),
            "category": category, "title": title, "severity": sev,
            "confidence": confidence if confidence in CONF_RANK else "needs-validation",
            "asset": asset, "endpoint": endpoint or "", "evidence": evidence or "",
            "description": description or "", "remediation": remediation or _REMEDIATION.get(category, ""),
            "references": references or [], "cve": cve, "source": source or category,
        })

    _http_findings(results, add)
    _tls_findings(results, add)
    _content_findings(results, add)
    _js_findings(results, add)
    _service_findings(results, add)
    _tool_findings(results, add)
    _redirect_findings(results, add)
    _cve_findings(results, add)

    # dedupe by fingerprint, keep the strongest
    best: dict[str, dict] = {}
    for f in out:
        k = f["fingerprint"]
        if k not in best or _stronger(f, best[k]):
            best[k] = f
    findings = sorted(best.values(),
                      key=lambda f: (-SEV_RANK[f["severity"]], -CONF_RANK[f["confidence"]]))

    counts = {s: 0 for s in SEV_RANK}
    conf = {c: 0 for c in CONF_RANK}
    for f in findings:
        counts[f["severity"]] += 1
        conf[f["confidence"]] += 1
    return {"findings": findings, "counts": counts, "confidence_counts": conf,
            "total": len(findings)}


def _stronger(a: dict, b: dict) -> bool:
    return (SEV_RANK[a["severity"]], CONF_RANK[a["confidence"]]) > \
           (SEV_RANK[b["severity"]], CONF_RANK[b["confidence"]])


# --------------------------------------------------------------- detectors
def _http_findings(r, add):
    for h in r.get("http", []) or []:
        url = h.get("final_url") or h.get("url") or ""
        is_https = url.startswith("https://")
        miss = (h.get("security_headers", {}) or {}).get("missing", []) or []
        key = {"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
               "X-Content-Type-Options"}
        important = [m for m in miss if m in key]
        if important:
            add("Security headers", "Missing security headers", "low", "confirmed", url,
                f"{len(miss)} absent: {', '.join(miss[:8])}",
                description="Security-relevant response headers are not set.",
                references=["https://owasp.org/www-project-secure-headers/"],
                source="http", token="headers")
        c = h.get("cors") or {}
        if c.get("risk") == "high":
            add("CORS", "CORS allows arbitrary origin with credentials", "high", "confirmed", url,
                c.get("note", ""), description="The server reflects an attacker-supplied Origin and allows credentials, enabling cross-origin reads of authenticated responses.",
                source="http", token="cors")
        elif c.get("risk") == "medium":
            add("CORS", "Permissive CORS policy", "medium", "confirmed", url,
                c.get("note", ""), description="The CORS policy reflects arbitrary origins.",
                source="http", token="cors")
        flags = h.get("set_cookie_flags", []) or []
        if flags:
            sev = "medium" if (is_https and any("Secure" in f for f in flags)) else "low"
            add("Cookie", "Insecure cookie attributes", sev, "confirmed", url,
                "; ".join(flags[:8]),
                description="Cookies are set without one or more of Secure / HttpOnly / SameSite.",
                source="http", token="cookies")
        # insecure redirect: http:// endpoint that does not upgrade to https
        if url.startswith("http://") and h.get("status") in (200, 403, 401):
            add("TLS", "Service reachable over plaintext HTTP", "low", "confirmed", url,
                f"HTTP {h.get('status')} served without redirect to HTTPS",
                description="The endpoint answers over unencrypted HTTP.", source="http", token="plain")


def _tls_findings(r, add):
    tls = r.get("tls", {}) or {}
    if not tls or tls.get("error"):
        return
    host = tls.get("host") or r.get("target", "")
    ep = f"https://{host}:{tls.get('port', 443)}"
    if tls.get("expired"):
        add("TLS", "Expired TLS certificate", "high", "confirmed", ep,
            f"not_after={tls.get('not_after')}", source="tls", token="expired")
    else:
        d = tls.get("days_until_expiry")
        if isinstance(d, int) and 0 <= d <= 21:
            add("TLS", "TLS certificate expiring soon", "low", "confirmed", ep,
                f"{d} day(s) until expiry", source="tls", token="expiring")
    ver = (tls.get("tls_version") or "")
    if re.match(r"^(SSLv\d|TLSv1(\.[01])?)$", ver):
        add("TLS", "Deprecated TLS protocol negotiated", "medium", "confirmed", ep,
            f"negotiated {ver}", description="TLS 1.0/1.1 (or SSL) are deprecated.",
            source="tls", token="proto")
    cipher = (tls.get("cipher") or "")
    if re.search(r"RC4|3DES|DES|NULL|EXPORT|MD5|_CBC_", cipher, re.I):
        add("TLS", "Weak TLS cipher negotiated", "medium", "needs-validation", ep,
            f"cipher {cipher}", source="tls", token="cipher")
    san = [s.lower() for s in (tls.get("san") or [])]
    tgt = (host or "").lower()
    if san and tgt and not _san_match(tgt, san):
        add("TLS", "Certificate hostname mismatch", "medium", "needs-validation", ep,
            f"{tgt} not in SAN {san[:4]}", source="tls", token="hostname")


def _san_match(host: str, san: list[str]) -> bool:
    for s in san:
        if s == host:
            return True
        if s.startswith("*.") and host.endswith(s[1:]) and host.count(".") == s.count("."):
            return True
    return False


def _content_findings(r, add):
    cont = r.get("content", {}) or {}
    conf_map = {"confirmed": "confirmed", "needs validation": "needs-validation",
                "informational": "informational"}
    for f in cont.get("findings", []) or []:
        add(_content_cat(f.get("category", "")), f"{f.get('category', 'Exposure')} exposed",
            f.get("severity"), conf_map.get(f.get("confidence"), "needs-validation"),
            f.get("url"), f.get("evidence", ""), remediation=f.get("remediation", ""),
            source="content", token=f.get("path", ""))
    for sm in cont.get("source_maps", []) or []:
        add("Sensitive file", "Source map exposed", "medium", "confirmed", sm.get("map"),
            sm.get("evidence", "original sources recoverable"),
            remediation="Remove .map files from production or restrict access.",
            source="content", token="sourcemap")


def _content_cat(category: str) -> str:
    c = (category or "").lower()
    if "api" in c or "swagger" in c or "graphql" in c:
        return "API exposure"
    if "actuator" in c or "status" in c or "disclosure" in c or "metrics" in c or "info" in c:
        return "Information disclosure"
    if "admin" in c:
        return "Exposed admin interface"
    if "listing" in c:
        return "Directory listing"
    return "Sensitive file"


def _js_findings(r, add):
    ja = r.get("jsanalyze", {}) or {}
    for s in ja.get("secrets", []) or []:
        add("Exposed secret", f"Potential {s.get('type', 'secret')} in JavaScript",
            s.get("severity", "medium"),
            "high" if s.get("confidence") == "high" else "needs-validation",
            s.get("url"), f"{s.get('type')} pattern matched (value redacted)",
            description="A credential-shaped string was found in client-side JavaScript. Verify out-of-band; never reuse the value.",
            source="js", token=f"secret:{s.get('type')}")
    for lib in ja.get("vulnerable_libs", []) or []:
        add("Outdated software", f"{lib.get('library')} {lib.get('version')} — known CVEs",
            lib.get("severity", "medium"), "needs-validation", lib.get("url"),
            lib.get("note", ""), cve=lib.get("note"),
            remediation=f"Upgrade to >= {lib.get('fixed_in')}.",
            source="js", token=f"lib:{lib.get('library')}:{lib.get('version')}")


def _service_findings(r, add):
    ports = r.get("ports", {}) or {}
    for ip, plist in ports.items():
        for p in plist or []:
            info = _RISKY_PORTS.get(p.get("port"))
            if not info:
                continue
            label, sev = info
            add("Exposed service", f"{label} exposed on {ip}:{p.get('port')}", sev,
                "needs-validation", f"{ip}:{p.get('port')}",
                (f"banner: {p.get('banner')}" if p.get("banner") else "port open"),
                description=f"{label} is reachable from the scanner. Exposure is not proof of weak auth — verify access controls.",
                source="ports", token=f"{ip}:{p.get('port')}")


def _tool_findings(r, add):
    tools = r.get("tools", {}) or {}
    for f in tools.get("nuclei", []) or []:
        info = f.get("info", {}) if isinstance(f, dict) else {}
        cls = info.get("classification", {}) if isinstance(info, dict) else {}
        add("Known vulnerability", info.get("name") or f.get("template-id") or "nuclei match",
            f.get("severity") or info.get("severity") or "info", "high",
            f.get("matched-at") or f.get("host") or "",
            f"nuclei template {f.get('template-id') or info.get('name')}",
            description=info.get("description", ""),
            references=(info.get("reference") or []) if isinstance(info.get("reference"), list) else [],
            cve=(cls.get("cve-id") if isinstance(cls, dict) else None),
            source="nuclei", token=f.get("template-id") or info.get("name"))
    for d in tools.get("dalfox", []) or []:
        loc = (d.get("data") or d.get("url")) if isinstance(d, dict) else str(d)
        add("Known vulnerability", "Reflected XSS (dalfox-verified)", "high", "confirmed",
            loc, "dalfox confirmed a working payload reflection",
            source="dalfox", token="xss")
    for o in (r.get("oob", {}) or {}).get("interactions", []) or []:
        pt = (o.get("point") or o.get("param") or o.get("url")) if isinstance(o, dict) else ""
        add("Known vulnerability", "Out-of-band interaction (blind SSRF/RCE/SQLi)", "high",
            "confirmed", pt, "the target called back to the OOB listener",
            source="oob", token="oob")


def _redirect_findings(r, add):
    red = ((r.get("url_intel", {}) or {}).get("categories", {}) or {}).get("redirect", []) or []
    for it in red[:50]:
        url = it.get("url") if isinstance(it, dict) else it
        if url:
            add("Open redirect", "Open-redirect candidate parameter", "medium",
                "needs-validation", url, "URL parameter looks redirect-related",
                description="A parameter commonly used for redirects — test for open redirect.",
                source="url_intel", token="redirect")


def _cve_findings(r, add):
    seen = set()
    for h in r.get("http", []) or []:
        banner = " ".join(filter(None, [h.get("server"), h.get("powered_by")]))
        _match_cve(banner, h.get("final_url") or h.get("url"), add, seen)
    for ip, plist in (r.get("ports", {}) or {}).items():
        for p in plist or []:
            if p.get("banner"):
                _match_cve(p["banner"], f"{ip}:{p.get('port')}", add, seen)


def _match_cve(text: str, endpoint: str, add, seen: set):
    if not text:
        return
    for prod_re, lo, fixed, cve, sev, note in _CVE_RULES:
        m = re.search(prod_re + r"[^\d]*(\d+\.\d+(?:\.\d+)?)", text, re.I)
        if not m:
            continue
        ver = m.group(1)
        if _lt(ver, fixed) and not _lt(ver, lo):
            key = (cve, ver, endpoint)
            if key in seen:
                continue
            seen.add(key)
            add("Outdated software", f"{text[:40].strip()} — {cve}", sev, "needs-validation",
                endpoint, f"version {ver} observed in banner/header",
                description=note, cve=cve if cve not in ("multiple", "EOL") else None,
                remediation=_REMEDIATION["Outdated software"], source="version-cve",
                token=f"{cve}:{ver}")
