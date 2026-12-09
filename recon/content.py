"""Content / sensitive-file discovery — curated, rate-limited, soft-404 aware.

Checklist #47-50 and PROMPT 10's file/backup/VCS/source-map exposure checks.
This is an ACTIVE module: it sends a small, fixed set of high-signal requests to
the target (not a brute-force wordlist). It is opt-in and only runs against hosts
the operator is authorized to test.

Design choices that keep signal high and footprint low:
  * a curated ~45-path list, not a 10k wordlist;
  * a soft-404 baseline (random path) so SPA catch-all 200s don't become findings;
  * per-path content markers to confirm a real exposure;
  * secret-bearing files (.env, wp-config.bak, .aws/credentials) record only that
    the file is exposed and which marker matched — never the file's contents.
"""

from __future__ import annotations

import re
import secrets as _secrets
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from .utils import DEFAULT_UA

# path, category, severity, marker-regex (None = rely on baseline heuristic)
PATHS: list[tuple[str, str, str, str | None]] = [
    # version control
    ("/.git/HEAD", "VCS exposure", "high", r"ref:\s*refs/"),
    ("/.git/config", "VCS exposure", "high", r"\[core\]"),
    ("/.svn/entries", "VCS exposure", "high", r"(?:^\d+|svn)"),
    ("/.hg/requires", "VCS exposure", "high", r"revlog|dotencode|store"),
    # environment / config / secrets (contents NEVER stored)
    ("/.env", "Environment file", "critical", r"(?m)^[A-Z0-9_]{2,}="),
    ("/.env.local", "Environment file", "critical", r"(?m)^[A-Z0-9_]{2,}="),
    ("/.env.production", "Environment file", "critical", r"(?m)^[A-Z0-9_]{2,}="),
    ("/config.json", "Config file", "medium", r"[:{]"),
    ("/appsettings.json", "Config file", "high", r"ConnectionStrings|AllowedHosts"),
    ("/application.properties", "Config file", "high", r"(?m)^[a-z0-9.]+="),
    ("/wp-config.php.bak", "Config backup", "critical", r"DB_(?:NAME|USER|PASSWORD)"),
    ("/config.php.bak", "Config backup", "critical", r"<\?php|define\("),
    ("/.htaccess", "Server config", "medium", r"RewriteEngine|AuthType|<Files"),
    ("/web.config", "Server config", "medium", r"<configuration|<system\."),
    ("/.aws/credentials", "Cloud credentials", "critical", r"aws_access_key_id"),
    ("/.npmrc", "Package creds", "high", r"_authToken|registry="),
    ("/.dockercfg", "Registry creds", "high", r"auth\"?\s*:"),
    ("/docker-compose.yml", "Infra file", "medium", r"(?m)^services:|image:"),
    ("/Dockerfile", "Infra file", "low", r"(?m)^FROM\s"),
    # backups / dumps
    ("/backup.zip", "Backup archive", "high", None),
    ("/backup.tar.gz", "Backup archive", "high", None),
    ("/backup.sql", "Database dump", "high", r"(?i)INSERT INTO|CREATE TABLE|DROP TABLE"),
    ("/db.sql", "Database dump", "high", r"(?i)INSERT INTO|CREATE TABLE"),
    ("/dump.sql", "Database dump", "high", r"(?i)INSERT INTO|CREATE TABLE"),
    ("/database.sql", "Database dump", "high", r"(?i)INSERT INTO|CREATE TABLE"),
    ("/.DS_Store", "Metadata leak", "low", r"Bud1|\x00\x00\x00\x01Bud1"),
    ("/site.zip", "Backup archive", "high", None),
    ("/www.zip", "Backup archive", "high", None),
    # API docs / surface
    ("/swagger.json", "API documentation", "info", r"\"swagger\"|\"openapi\""),
    ("/swagger/v1/swagger.json", "API documentation", "info", r"\"swagger\"|\"openapi\""),
    ("/openapi.json", "API documentation", "info", r"\"openapi\""),
    ("/v2/api-docs", "API documentation", "info", r"\"swagger\"|\"paths\""),
    ("/api-docs", "API documentation", "info", r"\"swagger\"|\"openapi\"|\"paths\""),
    ("/graphql", "GraphQL endpoint", "low", r"(?i)graphql|__schema|must be a POST"),
    # info disclosure / management
    ("/server-status", "Info disclosure", "medium", r"Apache Server Status|Server uptime"),
    ("/server-info", "Info disclosure", "medium", r"Apache Server Information"),
    ("/phpinfo.php", "Info disclosure", "medium", r"phpinfo\(\)|PHP Version"),
    ("/info.php", "Info disclosure", "medium", r"phpinfo\(\)|PHP Version"),
    ("/actuator", "Spring actuator", "medium", r"\"_links\"|health|self"),
    ("/actuator/env", "Spring actuator", "high", r"activeProfiles|propertySources"),
    ("/actuator/health", "Spring actuator", "low", r"\"status\""),
    ("/metrics", "Metrics endpoint", "low", r"# HELP|# TYPE|process_cpu"),
    # admin / panels
    ("/phpmyadmin/", "Admin panel", "info", r"(?i)phpmyadmin"),
    ("/.well-known/security.txt", "Disclosure policy", "info", r"Contact:"),
]

# category -> short remediation note
_REMEDIATION = {
    "VCS exposure": "Block access to .git/.svn/.hg; deploy from build artefacts, not the repo.",
    "Environment file": "Remove the file from the web root and rotate every value in it.",
    "Config backup": "Delete the backup from the web root and rotate affected credentials.",
    "Config file": "Restrict access; move config outside the web root.",
    "Server config": "Deny access to server-config files at the web server.",
    "Cloud credentials": "Remove and rotate the exposed keys immediately.",
    "Package creds": "Remove the file; rotate the registry token.",
    "Registry creds": "Remove the file; rotate credentials.",
    "Infra file": "Avoid serving infra files from the web root.",
    "Backup archive": "Remove archives from the web root; store backups off-host.",
    "Database dump": "Remove the dump; assume the data is compromised and rotate secrets.",
    "Metadata leak": "Strip .DS_Store/Thumbs.db from deployments.",
    "API documentation": "Restrict API docs to authenticated/internal users if not intended to be public.",
    "GraphQL endpoint": "Disable introspection in production; require auth.",
    "Info disclosure": "Disable status/info pages or restrict them to localhost.",
    "Spring actuator": "Secure actuator endpoints; never expose /env or /heapdump publicly.",
    "Metrics endpoint": "Restrict metrics to internal networks.",
    "Admin panel": "Restrict admin panels by network/auth.",
    "Disclosure policy": "Informational — a security.txt contact was published.",
}

_RANDOM_LEN = 24


def _base_url(host: str, http, verify: bool, timeout: float) -> str | None:
    """Pick the scheme that answers (prefer https)."""
    for scheme in ("https", "http"):
        try:
            r = http.get(f"{scheme}://{host}/", timeout=timeout, verify=verify,
                         allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
            if r.status_code < 500:
                return f"{scheme}://{host}"
        except Exception:
            continue
    return None


def _baseline(base: str, http, verify: bool, timeout: float) -> dict:
    """Fetch a random path to learn the soft-404 signature."""
    rnd = "/" + _secrets.token_hex(_RANDOM_LEN // 2) + ".html"
    try:
        r = http.get(base + rnd, timeout=timeout, verify=verify, allow_redirects=False,
                     headers={"User-Agent": DEFAULT_UA})
        body = r.text[:4096] if r.text else ""
        return {"status": r.status_code, "len": len(body),
                "html": "text/html" in (r.headers.get("Content-Type", "") or "")}
    except Exception:
        return {"status": 404, "len": 0, "html": False}


def discover(host: str, js_files: list[str] | None = None, timeout: float = 8.0,
             verify: bool = False, session=None, workers: int = 6) -> dict:
    """Probe the curated path set + source maps on ``host``. Rate-limited & opt-in."""
    http = session or requests
    base = _base_url(host, http, verify, timeout)
    out = {"base": base, "checked": 0, "findings": [], "source_maps": [], "error": None}
    if not base:
        out["error"] = "no HTTP/HTTPS service responded"
        return out

    bl = _baseline(base, http, verify, timeout)

    def probe(entry):
        path, category, severity, marker = entry
        url = base + path
        try:
            r = http.get(url, timeout=timeout, verify=verify, allow_redirects=False,
                         headers={"User-Agent": DEFAULT_UA})
        except Exception:
            return None
        if r.status_code in (301, 302, 307, 308, 401, 403):
            # exists but protected/redirected — only note 401/403 for admin/actuator
            if r.status_code in (401, 403) and category in ("Admin panel", "Spring actuator", "Info disclosure"):
                return {"path": path, "url": url, "status": r.status_code, "category": category,
                        "severity": "info", "confidence": "informational",
                        "evidence": f"HTTP {r.status_code} (present but access-controlled)",
                        "remediation": _REMEDIATION.get(category, "")}
            return None
        if r.status_code != 200:
            return None
        ctype = (r.headers.get("Content-Type", "") or "").lower()
        body = r.text[:8192] if r.text else ""
        clen = int(r.headers.get("Content-Length") or len(r.content or b""))
        # directory listing
        if re.search(r"Index of /|<title>\s*Index of", body, re.I):
            return {"path": path, "url": url, "status": 200, "category": "Directory listing",
                    "severity": "medium", "confidence": "confirmed",
                    "evidence": "directory listing enabled",
                    "remediation": "Disable auto-indexing on the web server."}
        confidence, ok = "needs validation", False
        if marker:
            if re.search(marker, body):
                ok, confidence = True, "confirmed"
        else:
            # no marker: trust a non-HTML 200 that differs from the soft-404 baseline
            non_html = "text/html" not in ctype
            differs = (r.status_code != bl["status"]) or (abs(len(body) - bl["len"]) > 64)
            if non_html and (differs or clen > 256):
                ok, confidence = True, "needs validation"
        if not ok:
            return None
        return {"path": path, "url": url, "status": 200, "category": category,
                "severity": severity, "confidence": confidence,
                "evidence": f"{category} exposed ({ctype or 'unknown type'}, {clen} bytes)",
                "remediation": _REMEDIATION.get(category, "")}

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    checked = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(probe, e) for e in PATHS]):
            checked += 1
            res = fut.result()
            if res:
                out["findings"].append(res)

    # source maps: derive <js>.map from discovered JS files (#50/#62)
    for js in (js_files or [])[:40]:
        if not js.lower().split("?")[0].endswith(".js"):
            continue
        murl = js.split("?")[0] + ".map"
        try:
            r = http.get(murl, timeout=timeout, verify=verify, allow_redirects=False,
                         headers={"User-Agent": DEFAULT_UA})
            checked += 1
            if r.status_code == 200 and re.search(r"\"version\"\s*:\s*3|sourcesContent|\"mappings\"", r.text[:4096] or ""):
                out["source_maps"].append({"js": js, "map": murl,
                                           "severity": "medium", "confidence": "confirmed",
                                           "evidence": "source map exposed (original sources recoverable)"})
        except Exception:
            continue

    out["checked"] = checked
    out["findings"].sort(key=lambda x: -rank.get(x["severity"], 0))
    return out
