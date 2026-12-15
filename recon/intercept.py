"""Live HTTP interception (mitmproxy) and captured-traffic analysis.

Two pieces live here:

  * :class:`InterceptStore` — a bounded, thread-safe buffer of proxied flows plus
    a small evidence engine that turns them into normalised findings (exposed
    files, directory listings, SQL/debug errors, permissive CORS, missing
    security headers, weak cookies, secrets and tokens in URLs).
  * :class:`Interceptor` — starts/stops ``mitmdump`` either inside the toolbox
    container (preferred, port 8080 mapped by compose) or from a host install,
    with the addon posting flows back to ``/api/intercept/ingest``.

Scope is enforced server-side on every ingested flow: an out-of-scope host is
counted and dropped before it can reach the flow table or the evidence engine.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from datetime import datetime
from urllib.parse import parse_qs, urlsplit

from . import findings as findings_mod
from . import tools as tools_mod

ROOT = tools_mod.ROOT
ADDON_HOST = ROOT / "docker" / "mitm_addon.py"
ADDON_DOCKER = "/opt/bountrex/mitm_addon.py"
DOCKER_PROXY_PORT = 8080
FLOW_CAP = 5000
BODY_CAP = 256 * 1024
FINDING_CAP = 2000

SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

SENSITIVE_PATHS = (
    (".git/config", "[core]", "Git repository configuration"),
    (".git/head", "ref:", "Git HEAD reference"),
    (".env", "=", "Environment file"),
    (".env.local", "=", "Environment file"),
    (".aws/credentials", "aws_access_key_id", "AWS credential file"),
    (".htpasswd", ":", "Apache password file"),
    ("id_rsa", "private key", "Private SSH key"),
    ("backup.zip", "", "Backup archive"),
    ("backup.sql", "", "Database backup"),
    ("dump.sql", "", "Database dump"),
    ("db.sql", "", "Database export"),
    ("config.php.bak", "<?php", "PHP configuration backup"),
    ("web.config", "<configuration", "IIS configuration file"),
    (".ds_store", "bud1", "macOS metadata file"),
)

_SQL_ERRORS = (
    r"you have an error in your sql syntax",
    r"sql syntax.*mysql",
    r"warning.*mysql_",
    r"postgresql.*error",
    r"pg_query\(\)",
    r"ora-\d{5}",
    r"sqlite/jdbc",
    r"unclosed quotation mark",
    r"microsoft ole db provider for sql server",
    r"sqlstate\[",
    r"syntax error at or near",
)
_DEBUG_ERRORS = (
    r"traceback \(most recent call last\)",
    r"java\.lang\.",
    r"at org\.springframework",
    r"whoops\\?",
    r"laravel",
    r"debug\s*=\s*true",
    r"stack trace:",
    r"notice:\s+undefined",
    r"fatal error:",
)
_SECRET_PATTERNS = (
    ("AWS access key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe secret key", "critical", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("Slack token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Private key", "critical", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JSON Web Token", "medium", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("GitHub token", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
)
_TOKEN_KEYS = {"token", "api_key", "apikey", "access_token", "auth", "session",
               "secret", "password", "sig", "signature"}


def _now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _lower_headers(headers) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items() if k}


def _header(headers: dict[str, str], name: str) -> str:
    return headers.get(name.lower(), "") or ""


def _redact(value: str) -> str:
    value = (value or "").strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:6] + "***" + value[-2:]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _origin(url: str) -> str:
    try:
        p = urlsplit(url)
        if not p.scheme or not p.netloc:
            return url
        return f"{p.scheme}://{p.netloc}"
    except ValueError:
        return url


def _finding(category: str, title: str, severity: str, confidence: str,
             url: str, evidence: str, *, remediation: str = "",
             description: str = "", source: str = "intercept",
             token: str = "") -> dict:
    asset = _host(url)
    fp = findings_mod._fp(category, asset, _origin(url), token or title)
    return {
        "fingerprint": fp,
        "category": category,
        "title": title,
        "severity": severity if severity in findings_mod.SEVR_RANK else "info",
        "confidence": confidence if confidence in findings_mod.CONF_RANK else "needs-validation",
        "asset": asset,
        "endpoint": url,
        "evidence": evidence,
        "description": description,
        "remediation": remediation,
        "source": source,
        "tool": "mitmproxy",
        "status": "new",
        "first_seen": _now_hms(),
        "last_seen": _now_hms(),
        "hits": 1,
    }


def analyse_flow(flow: dict) -> list[dict]:
    """Derive evidence-backed findings from one normalised flow.

    Heuristics are deliberately conservative: anything that needs an active
    verification probe is marked ``needs-validation`` rather than confirmed.
    """
    url = flow.get("url") or ""
    method = (flow.get("method") or "GET").upper()
    status = flow.get("status")
    req_headers = _lower_headers(flow.get("req_headers"))
    resp_headers = _lower_headers(flow.get("resp_headers"))
    ctype = (flow.get("content_type") or _header(resp_headers, "content-type")).split(";")[0].lower()
    body = (flow.get("resp_body_preview") or "")[:BODY_CAP]
    low_body = body.lower()
    out: list[dict] = []

    if not url or not str(url).startswith(("http://", "https://")):
        return out

    # 1. Exposed sensitive files (only when the body matches the expected marker).
    path = (urlsplit(url).path or "/").lower()
    for needle, marker, label in SENSITIVE_PATHS:
        if needle not in path:
            continue
        if status not in (200, 206):
            break
        if marker and marker.lower() not in low_body:
            break
        out.append(_finding(
            "Sensitive file", f"{label} exposed",
            "high" if needle in (".env", ".git/config", ".aws/credentials", "id_rsa") else "medium",
            "high", url,
            f"HTTP {status} returned expected {label} content marker.",
            remediation="Remove the file from the web root and rotate any exposed credentials.",
            description=f"A request to {url} returned content consistent with a {label}.",
            token=needle,
        ))
        break

    # 2. Directory listing.
    if status == 200 and any(m in low_body for m in (
        "<title>index of /", "directory listing for", "[to parent directory]")):
        out.append(_finding(
            "Information disclosure", "Directory listing enabled", "medium", "high",
            url, "Directory index page returned by the web server.",
            remediation="Disable directory indexes (autoindex off / Options -Indexes).",
            description="The server lists directory contents, exposing file names and structure.",
            token="dirlist",
        ))

    # 3. SQL error leakage.
    for pattern in _SQL_ERRORS:
        if re.search(pattern, body, re.I):
            snippet = re.search(pattern, body, re.I).group(0)
            out.append(_finding(
                "Information disclosure", "Database error message disclosed", "high",
                "needs-validation", url,
                f"Response body matched SQL error indicator: '{snippet[:80]}'.",
                remediation="Disable verbose database errors in production and return generic messages.",
                description="Verbose SQL errors can reveal schema and aid injection.",
                token="sqlerr",
            ))
            break

    # 4. Debug / stack trace leakage.
    for pattern in _DEBUG_ERRORS:
        if re.search(pattern, body, re.I):
            out.append(_finding(
                "Information disclosure", "Debug/stack trace disclosed", "medium",
                "needs-validation", url,
                f"Response body matched debug indicator: '{pattern}'.",
                remediation="Disable debug mode and detailed exception output in production.",
                description="Stack traces and framework debug output expose internals.",
                token="debug",
            ))
            break

    # 5. Permissive CORS.
    acao = _header(resp_headers, "access-control-allow-origin")
    acac = _header(resp_headers, "access-control-allow-credentials").lower()
    origin = _header(req_headers, "origin")
    if acao:
        if acao == "*" and acac == "true":
            out.append(_finding(
                "CORS misconfiguration", "Wildcard CORS with credentials", "high",
                "high", url, "Access-Control-Allow-Origin: * with credentials enabled.",
                remediation="Use an explicit origin allow-list; never combine '*' with credentials.",
                token="cors-cred",
            ))
        elif origin and acao.strip() == origin.strip() and acao.strip() != "*":
            sev = "high" if acac == "true" else "medium"
            out.append(_finding(
                "CORS misconfiguration", "Arbitrary origin reflected in CORS policy", sev,
                "high", url,
                f"Origin '{origin}' reflected in Access-Control-Allow-Origin.",
                remediation="Validate the Origin against a fixed allow-list.",
                token="cors-reflect",
            ))
        elif acao.strip() == "*":
            out.append(_finding(
                "CORS misconfiguration", "Wildcard CORS policy", "low", "high", url,
                "Access-Control-Allow-Origin: * without credentials.",
                remediation="Restrict CORS to trusted origins where cross-origin access is not intended.",
                token="cors-wild",
            ))

    # 6. Missing security headers (one finding per host, HTML responses only).
    if status and 200 <= int(status) < 400 and ctype in ("text/html", "application/xhtml+xml"):
        missing = [h for h in SECURITY_HEADERS if not _header(resp_headers, h)]
        if len(missing) >= 3:
            out.append(_finding(
                "Security headers", "Missing common security headers", "low", "high",
                url, "Missing: " + ", ".join(missing),
                remediation="Add CSP, HSTS, X-Content-Type-Options, X-Frame-Options and Referrer-Policy.",
                token="headers",
            ))

    # 7. Cookies missing Secure / HttpOnly (one per host).
    cookies = flow.get("set_cookie") or []
    if isinstance(cookies, str):
        cookies = [cookies]
    weak = []
    for cookie in cookies:
        low = (cookie or "").lower()
        name = (cookie or "").split("=", 1)[0].strip()
        if "httponly" not in low:
            weak.append(f"{name} (no HttpOnly)")
        if urlsplit(url).scheme == "https" and "secure" not in low:
            weak.append(f"{name} (no Secure)")
    if weak:
        out.append(_finding(
            "Cookie security", "Cookie missing protective attributes", "low", "high",
            url, "; ".join(sorted(set(weak))[:6]),
            remediation="Set HttpOnly and Secure on session cookies; use SameSite where appropriate.",
            token="cookie-flags",
        ))

    # 8. Version disclosure.
    server = _header(resp_headers, "server")
    powered = _header(resp_headers, "x-powered-by")
    version_bits = [x for x in (server, powered) if re.search(r"\d+\.\d+", x or "")]
    if version_bits:
        out.append(_finding(
            "Information disclosure", "Software version disclosed", "low", "high",
            url, "Headers: " + "; ".join(version_bits)[:160],
            remediation="Suppress product/version banners in server and application headers.",
            token="banner",
        ))

    # 9. Secrets in the response body (redacted preview only).
    for label, severity, rx in _SECRET_PATTERNS:
        match = rx.search(body)
        if match:
            out.append(_finding(
                "Exposed secret", f"{label} in response body", severity, "needs-validation",
                url, f"{label} pattern matched ({_redact(match.group(0))}).",
                remediation="Remove secrets from responses and rotate the exposed credential.",
                token=label,
            ))

    # 10. Tokens/credentials in the URL query string.
    try:
        q = parse_qs(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        q = {}
    exposed_keys = sorted({k for k in q if k.lower() in _TOKEN_KEYS})
    if exposed_keys:
        out.append(_finding(
            "Sensitive data in URL", "Credential-like parameter in URL", "medium",
            "needs-validation", url,
            "Query parameters: " + ", ".join(exposed_keys),
            remediation="Move credentials to headers or POST bodies; avoid logging URLs with tokens.",
            token="url-token",
        ))

    # 11. Authentication surface (useful discovery, not a vulnerability).
    if method == "POST" and status in (200, 201, 302, 401, 403) and any(
            k in path for k in ("login", "signin", "auth", "session", "token")):
        out.append(_finding(
            "Authentication surface", "Authentication endpoint observed", "info",
            "informational", url, f"POST {url} returned HTTP {status}.",
            description="Captured login/auth traffic; review lockout, MFA and session handling.",
            token="auth-surface",
        ))
    return out


class InterceptStore:
    """Thread-safe bounded store of proxied flows, findings and discovery."""

    def __init__(self, cap: int = FLOW_CAP):
        self._flows: deque[dict] = deque(maxlen=cap)
        self._findings: dict[str, dict] = {}
        self._dropped: deque[dict] = deque(maxlen=300)
        self._lock = threading.RLock()
        self._seq = 0
        self._started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.total_ingested = 0
        self.total_dropped = 0
        self.bytes_seen = 0

    # ---------------------------------------------------------------- ingest
    def ingest(self, flow: dict, scope=None) -> dict:
        if not isinstance(flow, dict):
            return {"ok": False, "error": "flow must be an object"}
        url = str(flow.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            return {"ok": False, "error": "url must be absolute http(s)"}
        if scope is not None:
            try:
                allowed, reason = scope.is_in_scope(url)
            except Exception:
                allowed, reason = False, "scope check failed"
            if not allowed:
                with self._lock:
                    self.total_dropped += 1
                    self._dropped.append({"url": url, "reason": reason,
                                          "time": _now_hms()})
                return {"ok": False, "dropped": True, "reason": reason}
        normalised = self._normalise(flow)
        new_findings = analyse_flow(normalised)
        with self._lock:
            self._seq += 1
            normalised["n"] = self._seq
            normalised["time"] = normalised.get("time") or _now_hms()
            self._flows.append(normalised)
            self.total_ingested += 1
            self.bytes_seen += int(normalised.get("size") or 0)
            for f in new_findings:
                existing = self._findings.get(f["fingerprint"])
                if existing:
                    existing["last_seen"] = f["last_seen"]
                    existing["hits"] = int(existing.get("hits") or 1) + 1
                    if f["severity"] and findings_mod.SEV_RANK.get(
                            f["severity"], 0) > findings_mod.SEV_RANK.get(existing.get("severity", "info"), 0):
                        existing["severity"] = f["severity"]
                else:
                    self._findings[f["fingerprint"]] = f
                if len(self._findings) > FINDING_CAP:
                    oldest = min(self._findings.values(), key=lambda x: x.get("last_seen", ""))
                    self._findings.pop(oldest.get("fingerprint"), None)
        return {"ok": True, "flow": normalised, "findings": len(new_findings)}

    def _normalise(self, flow: dict) -> dict:
        url = str(flow.get("url") or "")
        headers = _lower_headers(flow.get("resp_headers"))
        body = str(flow.get("resp_body_preview") or "")[:BODY_CAP]
        set_cookie = flow.get("set_cookie")
        if not set_cookie and headers.get("set-cookie"):
            set_cookie = [headers["set-cookie"]]
        try:
            size = int(flow.get("size") or len(body) or headers.get("content-length") or 0)
        except (TypeError, ValueError):
            size = len(body)
        return {
            "method": (flow.get("method") or "GET").upper(),
            "url": url,
            "status": flow.get("status"),
            "reason": flow.get("reason") or "",
            "ms": flow.get("ms"),
            "size": size,
            "content_type": (flow.get("content_type")
                             or headers.get("content-type", "")).split(";")[0],
            "server": headers.get("server", ""),
            "scheme": flow.get("scheme") or urlsplit(url).scheme,
            "host": flow.get("host") or _host(url),
            "req_headers": flow.get("req_headers") or {},
            "resp_headers": flow.get("resp_headers") or {},
            "set_cookie": set_cookie or [],
            "resp_body_preview": body[:4096],
            "source": flow.get("source") or "mitmproxy",
        }

    # --------------------------------------------------------------- queries
    def flows(self, limit: int = 500, since: int = 0, status: str = "",
              method: str = "", query: str = "") -> list[dict]:
        with self._lock:
            rows = list(self._flows)
        if since:
            rows = [r for r in rows if int(r.get("n") or 0) > since]
        if status:
            rows = [r for r in rows if str(r.get("status") or "") == status]
        if method:
            rows = [r for r in rows if r.get("method") == method.upper()]
        if query:
            q = query.lower()
            rows = [r for r in rows if q in (r.get("url") or "").lower()]
        return rows[-max(1, min(5000, int(limit))):]

    def findings(self) -> list[dict]:
        with self._lock:
            rows = list(self._findings.values())
        return sorted(rows, key=lambda f: (-findings_mod.SEV_RANK.get(f.get("severity", "info"), 0),
                                           -int(f.get("hits") or 1)))

    def discovered(self) -> dict:
        with self._lock:
            rows = list(self._flows)
        urls, paths, params, hosts, js = [], [], set(), set(), []
        seen = set()
        for r in rows:
            url = r.get("url") or ""
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
            try:
                p = urlsplit(url)
            except ValueError:
                continue
            if p.hostname:
                hosts.add(p.hostname.lower())
            if p.path:
                paths.append(p.path)
            for k in parse_qs(p.query, keep_blank_values=True):
                params.add(k)
            if (p.path or "").lower().endswith(".js"):
                js.append(url)
        return {
            "urls": urls[:2000],
            "total_urls": len(urls),
            "paths": sorted(set(paths))[:2000],
            "path_count": len(set(paths)),
            "params": sorted(params),
            "hosts": sorted(hosts),
            "js_files": js[:1000],
            "findings": self.findings()[:500],
        }

    def stats(self) -> dict:
        with self._lock:
            flows = len(self._flows)
            findings = len(self._findings)
            dropped = self.total_dropped
            ingested = self.total_ingested
            by_sev = {s: 0 for s in findings_mod.SEVR_RANK}
            for f in self._findings.values():
                by_sev[f.get("severity", "info")] = by_sev.get(f.get("severity", "info"), 0) + 1
            recent = self._flows[-1]["n"] if self._flows else 0
        return {
            "flows": flows,
            "ingested": ingested,
            "dropped": dropped,
            "findings": findings,
            "by_severity": by_sev,
            "last_seq": recent,
            "started": self._started,
        }

    def dropped(self, limit: int = 100) -> list[dict]:
        with self._lock:
            return list(self._dropped)[-limit:]

    def clear(self) -> dict:
        with self._lock:
            self._flows.clear()
            self._findings.clear()
            self._dropped.clear()
            self._seq = 0
            self.total_ingested = 0
            self.total_dropped = 0
            self.bytes_seen = 0
            self._started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return self.stats()

    # -------------------------------------------------------------- promote
    def assessment(self, target: str = "") -> dict:
        """Build a findings assessment from captured evidence (for promotion)."""
        rows = self.findings()
        counts = {s: 0 for s in findings_mod.SEVR_RANK}
        conf = {c: 0 for c in findings_mod.CONF_RANK}
        for f in rows:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            conf[f["confidence"]] = conf.get(f["confidence"], 0) + 1
        rows = sorted(rows, key=lambda f: (-findings_mod.SEV_RANK.get(f["severity"], 0),
                                           -findings_mod.CONF_RANK.get(f["confidence"], 0)))
        return {
            "findings": rows,
            "counts": counts,
            "confidence_counts": conf,
            "total": len(rows),
            "status_counts": {"new": len(rows), "recurring": 0, "changed": 0, "resolved": 0},
            "resolved": [],
            "source": "mitmproxy",
            "target": target,
        }

    def results(self, target: str = "", scope_summary: dict | None = None) -> dict:
        disc = self.discovered()
        return {
            "target": target,
            "kind": "domain",
            "workflow": "intercept",
            "traffic": self.flows(limit=2000),
            "intercept": {
                "stats": self.stats(),
                "dropped": self.dropped(200),
                "discovered": disc,
                "scope": scope_summary or {},
            },
            "spider": {"urls": disc["urls"], "paths": disc["paths"],
                       "js_files": disc["js_files"], "forms": [],
                       "stats": {"fetched": disc["total_urls"]},
                       "source": "mitmproxy"},
            "assessment": self.assessment(target),
        }


class Interceptor:
    """Start/stop ``mitmdump`` and expose its status."""

    def __init__(self, app_port: int = 7878):
        self.app_port = int(app_port or 7878)
        self._proc: subprocess.Popen | None = None
        self._lock = threading.RLock()
        self._log: deque[str] = deque(maxlen=200)
        self._mode = ""
        self._proxy_port = DOCKER_PROXY_PORT
        self._token = ""
        self._started = ""
        self._error = ""
        self._reader_threads: list[threading.Thread] = []

    # ---------------------------------------------------------------- support
    def host_available(self) -> bool:
        return bool(shutil.which("mitmdump"))

    def docker_available(self) -> bool:
        try:
            return bool(tools_mod.container_running())
        except Exception:
            return False

    def available(self) -> dict:
        return {
            "host": self.host_available(),
            "docker": self.docker_available(),
            "addon": ADDON_HOST.exists(),
        }

    # ---------------------------------------------------------------- control
    def start(self, *, token: str, mode: str = "auto", port: int = DOCKER_PROXY_PORT,
              ingest_host: str = "127.0.0.1") -> dict:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                return {"ok": False, "error": "The interceptor is already running.",
                        **self.status()}
            mode = (mode or "auto").lower()
            docker_ok = self.docker_available()
            host_ok = self.host_available()
            if mode == "auto":
                mode = "docker" if docker_ok else ("host" if host_ok else "")
            if mode == "docker" and not docker_ok:
                return {"ok": False, "error": "Toolbox container is not running."}
            if mode == "host" and not host_ok:
                return {"ok": False,
                        "error": "mitmdump is not installed on the host (pip install mitmproxy)."}
            if not mode:
                return {"ok": False,
                        "error": "mitmproxy is unavailable. Start the toolbox (it includes "
                                 "mitmproxy) or install it with: pip install mitmproxy"}
            if not ADDON_HOST.exists():
                return {"ok": False, "error": f"Missing addon: {ADDON_HOST}"}

            self._token = token
            self._error = ""
            self._log.clear()
            ingest_url = f"http://{ingest_host}:{self.app_port}/api/intercept/ingest"
            if mode == "docker":
                # The container reaches the Flask app through host.docker.internal
                # (compose adds the host-gateway mapping); port 8080 is published.
                ingest_url = f"http://host.docker.internal:{self.app_port}/api/intercept/ingest"
                cmd = [
                    "docker", "exec", "-e", f"BOUNTREX_INGEST_URL={ingest_url}",
                    "-e", f"BOUNTREX_INGEST_TOKEN={token}",
                    tools_mod.CONTAINER, "mitmdump", "-q",
                    "-s", ADDON_DOCKER,
                    "--listen-host", "0.0.0.0",
                    "--listen-port", str(DOCKER_PROXY_PORT),
                ]
                self._proxy_port = DOCKER_PROXY_PORT
            else:
                cmd = [
                    "mitmdump", "-q", "-s", str(ADDON_HOST),
                    "--listen-host", "127.0.0.1",
                    "--listen-port", str(port),
                ]
                self._proxy_port = int(port)
            env = dict(os.environ)
            env["BOUNTREX_INGEST_URL"] = ingest_url
            env["BOUNTREX_INGEST_TOKEN"] = token
            try:
                self._proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", env=env, bufsize=1,
                )
            except FileNotFoundError:
                self._error = "mitmdump/docker executable not found."
                return {"ok": False, "error": self._error}
            except Exception as exc:  # noqa: BLE001
                self._error = str(exc)
                return {"ok": False, "error": self._error}
            self._mode = mode
            self._started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            def _reader(proc):
                try:
                    for line in proc.stdout or []:
                        self._log.append((line or "").rstrip())
                except Exception:  # noqa: BLE001
                    pass

            th = threading.Thread(target=_reader, args=(self._proc,), daemon=True)
            th.start()
            self._reader_threads = [th]
            # Give mitmdump a moment to bind and surface an immediate failure.
            time.sleep(1.4)
            if self._proc.poll() is not None:
                code = self._proc.returncode
                tail = "\n".join(list(self._log)[-8:])
                self._error = (tail or f"mitmdump exited with code {code}")[:500]
                self._proc = None
                return {"ok": False, "error": self._error}
            return {"ok": True, **self.status()}

    def stop(self) -> dict:
        with self._lock:
            proc, self._proc = self._proc, None
        if proc and proc.poll() is None:
            try:
                if self._mode == "docker":
                    subprocess.run(["docker", "exec", tools_mod.CONTAINER,
                                    "pkill", "-f", "mitmdump"],
                                   capture_output=True, timeout=15)
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            except Exception as exc:  # noqa: BLE001
                self._log.append(f"stop error: {exc}")
        return self.status()

    def status(self) -> dict:
        running = bool(self._proc and self._proc.poll() is None)
        with self._lock:
            return {
                "running": running,
                "mode": self._mode,
                "proxy_port": self._proxy_port,
                "proxy_url": f"http://127.0.0.1:{self._proxy_port}",
                "started": self._started,
                "log": list(self._log)[-40:],
                "error": self._error,
                "available": self.available(),
            }

    def cleanup(self) -> None:
        try:
            if self._proc and self._proc.poll() is None:
                self.stop()
        except Exception:
            pass
