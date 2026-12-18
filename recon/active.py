"""Light, non-destructive active probing.

These functions DO touch the target: a TCP connect scan, one HTTP GET per
scheme, a TLS handshake, and a robots.txt/sitemap fetch. Nothing here sends
exploit payloads or more than a handful of requests. Run it only against
assets you are authorized to test.
"""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin

import requests

# Recon intentionally probes hosts with broken/self-signed certs when the user
# turns TLS verification off, so silence urllib3's per-request warning.
try:
    from urllib3.exceptions import InsecureRequestWarning

    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except Exception:  # pragma: no cover
    pass

from .utils import DEFAULT_UA

# Common, high-signal ports. Service names are the usual defaults.
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    2375: "docker", 2376: "docker-tls", 3000: "dev-http", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5601: "kibana", 5900: "vnc", 6379: "redis",
    7001: "weblogic", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS — forces HTTPS",
    "content-security-policy": "CSP — mitigates XSS / injection",
    "x-frame-options": "clickjacking protection",
    "x-content-type-options": "MIME-sniffing protection",
    "referrer-policy": "referrer leakage control",
    "permissions-policy": "browser feature restriction",
}

# Very small header/body technology signature set (extend freely).
TECH_SIGNATURES = [
    ("Server", r"nginx", "nginx"),
    ("Server", r"apache", "Apache"),
    ("Server", r"microsoft-iis", "IIS"),
    ("Server", r"cloudflare", "Cloudflare"),
    ("Server", r"litespeed", "LiteSpeed"),
    ("X-Powered-By", r"php", "PHP"),
    ("X-Powered-By", r"asp\.net", "ASP.NET"),
    ("X-Powered-By", r"express", "Express"),
    ("X-Powered-By", r"next\.js", "Next.js"),
    ("X-Generator", r"wordpress", "WordPress"),
    ("Set-Cookie", r"wordpress_", "WordPress"),
    ("Set-Cookie", r"laravel_session", "Laravel"),
    ("Set-Cookie", r"csrftoken", "Django"),
    ("Set-Cookie", r"PHPSESSID", "PHP"),
    ("Set-Cookie", r"JSESSIONID", "Java/JSP"),
    ("Via", r"varnish", "Varnish"),
]
BODY_SIGNATURES = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/_next/static", "Next.js"),
    (r"drupal-settings-json|/sites/default/files", "Drupal"),
    (r"joomla", "Joomla"),
    (r"cdn\.shopify\.com", "Shopify"),
    (r"X-Drupal-Cache", "Drupal"),
    (r"__NUXT__", "Nuxt.js"),
    (r"ng-version=", "Angular"),
    (r"data-reactroot|react-dom", "React"),
]


# --------------------------------------------------------------------------- #
# Port scan
# --------------------------------------------------------------------------- #
def scan_ports(ip: str, ports=None, timeout: float = 1.5, workers: int = 100) -> list[dict]:
    """TCP connect scan with a light banner grab on open ports."""
    ports = ports or sorted(COMMON_PORTS)
    open_ports: list[dict] = []

    def probe(port: int):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) != 0:
                    return None
                banner = ""
                try:
                    sock.settimeout(1.2)
                    data = sock.recv(128)
                    banner = data.decode("latin-1", "ignore").strip()
                except Exception:
                    pass
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner": banner[:120],
                }
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe, p) for p in ports]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                open_ports.append(res)
    return sorted(open_ports, key=lambda x: x["port"])


# --------------------------------------------------------------------------- #
# HTTP fingerprint
# --------------------------------------------------------------------------- #
def http_probe(host: str, timeout: float = 8.0, verify_ssl: bool = True, session=None) -> list[dict]:
    """Fetch http:// and https:// roots and fingerprint the responses."""
    http = session or requests
    results = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            resp = http.get(
                url,
                timeout=timeout,
                verify=verify_ssl,
                allow_redirects=True,
                headers={"User-Agent": DEFAULT_UA, "Accept": "*/*"},
            )
        except requests.exceptions.SSLError as exc:
            results.append({"url": url, "error": f"TLS error: {exc}"})
            continue
        except Exception:
            continue

        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text[:200_000] if resp.text else ""
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:160]

        present = {h: headers[h] for h in SECURITY_HEADERS if h in headers}
        missing = [h for h in SECURITY_HEADERS if h not in headers]

        results.append({
            "url": url,
            "final_url": resp.url,
            "status": resp.status_code,
            "server": resp.headers.get("Server"),
            "powered_by": resp.headers.get("X-Powered-By"),
            "title": title,
            "content_type": resp.headers.get("Content-Type"),
            "redirect_chain": [r.url for r in resp.history] + ([resp.url] if resp.history else []),
            "technologies": _fingerprint(resp.headers, body),
            "security_headers": {
                "present": present,
                "missing": missing,
                "missing_labels": {h: SECURITY_HEADERS[h] for h in missing},
            },
            "interesting_headers": _interesting_headers(resp.headers),
            "set_cookie_flags": _cookie_flags(resp),
            "cors": _cors_probe(resp.url, http, verify_ssl, timeout),
            "forms": _extract_forms(body, resp.url),
        })
    return results


_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_FIELD_RE = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.I)
_ATTR_RE = re.compile(r"""(\w[\w-]*)\s*=\s*["']?([^"'\s>]+)""")


def _attrs(s: str) -> dict:
    return {k.lower(): v for k, v in _ATTR_RE.findall(s or "")}


def _extract_forms(body: str, page_url: str) -> list[dict]:
    """Best-effort <form> parsing — action, method and field names (checklist #54)."""
    forms = []
    for fattr, inner in _FORM_RE.findall(body or "")[:30]:
        a = _attrs(fattr)
        names = []
        for fld in _FIELD_RE.findall(inner):
            nm = _attrs(fld).get("name")
            if nm and nm not in names:
                names.append(nm)
        if not names:
            continue
        action = a.get("action") or page_url
        try:
            action = urljoin(page_url, action)
        except Exception:
            pass
        forms.append({"action": action, "method": (a.get("method") or "get").upper(),
                      "params": names[:40]})
    return forms


def _cors_probe(url: str, http, verify_ssl: bool, timeout: float) -> dict | None:
    """Reflect an arbitrary Origin and classify the CORS policy (checklist #38)."""
    origin = "https://cors-probe.example"
    try:
        resp = http.get(url, timeout=timeout, verify=verify_ssl, allow_redirects=False,
                        headers={"User-Agent": DEFAULT_UA, "Origin": origin})
    except Exception:
        return None
    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").lower()
    if not acao:
        return {"acao": None, "note": "no CORS headers"}
    ctype = (resp.headers.get("Content-Type") or "").lower()
    reflects = acao == origin
    wildcard = acao == "*"
    risk, note = "info", f"ACAO={acao[:80]}"
    if reflects and acac == "true":
        risk, note = "high", "reflects arbitrary Origin WITH credentials"
    elif reflects:
        risk, note = "medium", "reflects arbitrary Origin"
    elif wildcard and acac == "true":
        risk, note = "medium", "wildcard ACAO with credentials"
    elif wildcard:
        # Wildcard on public HTML is not a meaningful CORS flaw: the browser
        # forbids sending credentials with '*', so any origin can only read
        # content that is already public. On API/non-HTML responses it exposes
        # readable data, so it remains reportable.
        if "text/html" in ctype:
            risk, note = "info", "wildcard ACAO on public HTML document"
        else:
            risk, note = "medium", "wildcard ACAO allows any origin"
    return {"acao": acao, "acac": acac or None, "reflects_origin": reflects,
            "wildcard": wildcard, "risk": risk, "note": note}


def _fingerprint(headers, body: str) -> list[str]:
    found = set()
    for header, pattern, name in TECH_SIGNATURES:
        val = headers.get(header, "")
        if val and re.search(pattern, val, re.I):
            found.add(name)
    for pattern, name in BODY_SIGNATURES:
        if re.search(pattern, body, re.I):
            found.add(name)
    gen = headers.get("X-Generator") or ""
    if gen:
        found.add(gen.split("/")[0].strip())
    return sorted(found)


def _interesting_headers(headers) -> dict:
    keys = [
        "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
        "via", "x-cache", "x-amz-cf-id", "x-served-by", "x-backend-server",
        "x-generator", "x-drupal-cache", "access-control-allow-origin",
    ]
    low = {k.lower(): v for k, v in headers.items()}
    return {k: low[k] for k in keys if k in low}


def _cookie_flags(resp) -> list[str]:
    """Flag cookies set without HttpOnly / Secure / SameSite (checklist #37)."""
    notes = []
    for c in resp.cookies:
        httponly = c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly")
        samesite = c.has_nonstandard_attr("SameSite") or c.has_nonstandard_attr("samesite")
        if not httponly:
            notes.append(f"{c.name}: missing HttpOnly")
        if not c.secure:
            notes.append(f"{c.name}: missing Secure")
        if not samesite:
            notes.append(f"{c.name}: missing SameSite")
    return notes


# --------------------------------------------------------------------------- #
# .well-known resources (security.txt etc.)
# --------------------------------------------------------------------------- #
def wellknown_resources(host: str, timeout: float = 8.0, verify_ssl: bool = True,
                        session=None) -> dict:
    """Fetch security.txt and note other .well-known resources (checklist #5/#44)."""
    http = session or requests
    out: dict = {"security_txt": None, "security_txt_url": None, "found": []}
    for scheme in ("https", "http"):
        base = f"{scheme}://{host}"
        for path in ("/.well-known/security.txt", "/security.txt"):
            try:
                resp = http.get(base + path, timeout=timeout, verify=verify_ssl,
                                headers={"User-Agent": DEFAULT_UA})
                ctype = resp.headers.get("Content-Type", "")
                if resp.status_code == 200 and "text" in ctype and "Contact" in resp.text:
                    out["security_txt"] = resp.text[:2000]
                    out["security_txt_url"] = base + path
                    break
            except Exception:
                continue
        if out["security_txt"]:
            break
    for name in ("openid-configuration", "change-password", "assetlinks.json",
                 "apple-app-site-association"):
        try:
            resp = http.get(f"https://{host}/.well-known/{name}", timeout=timeout,
                            verify=verify_ssl, headers={"User-Agent": DEFAULT_UA})
            if resp.status_code == 200:
                out["found"].append(name)
        except Exception:
            continue
    return out


# --------------------------------------------------------------------------- #
# TLS certificate
# --------------------------------------------------------------------------- #
def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Grab certificate details even when the chain is invalid/expired."""
    out: dict = {"host": host, "port": port}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                out["tls_version"] = ssock.version()
                out["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
                der = ssock.getpeercert(binary_form=True)
        if der:
            out.update(_parse_cert(der))
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)
    return out


def _parse_cert(der: bytes) -> dict:
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return {"note": "cryptography not installed — cert details skipped."}
    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except Exception:
            san = []
        not_after = cert.not_valid_after_utc
        from datetime import datetime, timezone

        days_left = (not_after - datetime.now(timezone.utc)).days
        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": str(cert.not_valid_before_utc),
            "not_after": str(not_after),
            "days_until_expiry": days_left,
            "expired": days_left < 0,
            "serial": format(cert.serial_number, "x"),
            "san": san,
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": f"cert parse failed: {exc}"}


# --------------------------------------------------------------------------- #
# robots.txt / sitemap
# --------------------------------------------------------------------------- #
def robots_and_sitemap(host: str, timeout: float = 8.0, verify_ssl: bool = True, session=None) -> dict:
    http = session or requests
    out = {"robots": None, "disallowed": [], "sitemaps": []}
    for scheme in ("https", "http"):
        try:
            resp = http.get(
                f"{scheme}://{host}/robots.txt",
                timeout=timeout,
                verify=verify_ssl,
                headers={"User-Agent": DEFAULT_UA},
            )
            if resp.status_code == 200 and "text" in resp.headers.get("Content-Type", ""):
                out["robots"] = resp.text[:4000]
                for line in resp.text.splitlines():
                    low = line.lower().strip()
                    if low.startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            out["disallowed"].append(path)
                    elif low.startswith("sitemap:"):
                        out["sitemaps"].append(line.split(":", 1)[1].strip())
                out["disallowed"] = out["disallowed"][:80]
                break
        except Exception:
            continue
    return out
