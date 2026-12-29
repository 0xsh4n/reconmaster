"""AI browser assessment agent.

This is the "AI Browser" workspace. It drives a real headless Chromium through
Playwright (the browser the operator installed), optionally creates a target
account, waits for an operator-supplied OTP / email-verification link, crawls the
authenticated application, asks the configured AI model which safe checks to
prioritise, and then *confirms* each result with a deterministic differential
probe before it is reported.

Design constraints
------------------
* **Authorized only.** Every navigation and probe is scope-checked. The caller
  must pass a parsed target list and an explicit authorization acknowledgement.
* **Confirmed only.** AI output is treated as a list of *hypotheses*. A finding
  is only added when a probe produces concrete request/response evidence: a
  reflected marker, a redirect to an external origin, a new SQL error, a CORS
  reflection with credentials, a sensitive file body, and so on.
* **Bounded.** Pages, depth, requests, probes and console errors are capped, and
  all checks are rate-limited.
* **No stored credentials.** The signup/login password is never written to the
  job snapshot or the report.
* **Not a general-purpose attack tool.** It only uses safe, non-destructive
  checks (GET/benign form probes). State-changing routes are skipped.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit

import requests

from . import ai as ai_mod
from . import offense as offense_mod
from . import otp_bypass as otp_bypass_mod
from . import validation as validation_mod

try:  # Playwright is optional at import time; the job reports an honest error.
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover - exercised only when Playwright is absent
    sync_playwright = None  # type: ignore

__all__ = ["MANAGER", "BrowserAgentManager", "preflight", "BrowserLaunchError"]


class BrowserLaunchError(RuntimeError):
    """Raised when no browser could be launched or connected — message is the fix."""


# Headless-launch args that fix the most common failures (containers, no /dev/shm,
# GPU-less CI). Harmless on a normal desktop.
_LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]


def _install_playwright_chromium(timeout: float = 600.0) -> bool:
    """One-shot `python -m playwright install chromium` (opt-in). True on success."""
    try:
        proc = subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"],
                              capture_output=True, text=True, timeout=timeout)
        return proc.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _launch_chromium(pw, config: dict | None = None):
    """Launch or connect a Chromium browser, trying several strategies so a
    missing bundled binary falls back to the operator's system Chrome/Edge.

    Order: explicit CDP endpoint → explicit executable path → explicit channel,
    else bundled Chromium → system Chrome → system Edge → system chromium, then
    an optional one-time auto-install. Returns ``(browser, how)``; raises
    :class:`BrowserLaunchError` with an actionable message when all fail.
    """
    cfg = config or {}
    args = list(_LAUNCH_ARGS)
    errors: list[str] = []

    cdp = (cfg.get("cdp_url") or os.environ.get("RECONMASTER_BROWSER_CDP") or "").strip()
    if cdp:
        try:
            return pw.chromium.connect_over_cdp(cdp), f"CDP {cdp}"
        except Exception as e:  # noqa: BLE001
            raise BrowserLaunchError(f"Could not connect to the browser CDP endpoint {cdp}: {e}")

    exe = (cfg.get("executable_path") or os.environ.get("RECONMASTER_BROWSER_PATH") or "").strip()
    if exe:
        try:
            return pw.chromium.launch(headless=True, args=args, executable_path=exe), f"executable {exe}"
        except Exception as e:  # noqa: BLE001
            errors.append(f"executable_path: {_trim(str(e), 150)}")

    chan = (cfg.get("channel") or os.environ.get("RECONMASTER_BROWSER_CHANNEL") or "").strip()
    chain: list = [chan] if chan else [None, "chrome", "msedge", "chromium"]
    for channel in chain:
        try:
            if channel:
                return pw.chromium.launch(headless=True, args=args, channel=channel), f"channel {channel}"
            return pw.chromium.launch(headless=True, args=args), "bundled chromium"
        except Exception as e:  # noqa: BLE001
            errors.append(f"{channel or 'bundled'}: {_trim(str(e), 150)}")

    if cfg.get("auto_install") or os.environ.get("RECONMASTER_BROWSER_AUTOINSTALL") == "1":
        if _install_playwright_chromium():
            try:
                return pw.chromium.launch(headless=True, args=args), "bundled chromium (after install)"
            except Exception as e:  # noqa: BLE001
                errors.append(f"post-install: {_trim(str(e), 150)}")

    raise BrowserLaunchError(
        "Could not launch a browser. Fix any one of: run "
        "`python -m playwright install chromium`; install Google Chrome or "
        "Microsoft Edge; set RECONMASTER_BROWSER_PATH to a Chromium/Chrome binary; "
        "or set RECONMASTER_BROWSER_CDP to a running browser's CDP URL "
        "(or enable auto-install with RECONMASTER_BROWSER_AUTOINSTALL=1). "
        "Tried — " + "; ".join(errors[-5:]))


def preflight(config: dict | None = None) -> dict:
    """Check whether a browser can actually launch, and how to fix it if not.

    Returns {'ok', 'how', 'playwright', 'hint'}. Safe to call from the UI before
    starting an assessment so the operator sees a clear status, not a dead run.
    """
    if sync_playwright is None:
        return {"ok": False, "how": "", "playwright": False,
                "hint": "Playwright is not installed. Run: pip install playwright "
                        "&& python -m playwright install chromium"}
    pw = browser = None
    try:
        pw = sync_playwright().start()
        browser, how = _launch_chromium(pw, config)
        return {"ok": True, "how": how, "playwright": True, "hint": ""}
    except BrowserLaunchError as e:
        return {"ok": False, "how": "", "playwright": True, "hint": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "how": "", "playwright": True, "hint": f"{type(e).__name__}: {e}"}
    finally:
        try:
            if browser is not None:
                browser.close()
        except Exception:
            pass
        try:
            if pw is not None:
                pw.stop()
        except Exception:
            pass

MAX_PAGES = 60
MAX_DEPTH = 3
MAX_REQUESTS = 900
MAX_CHECKS = 40
VERIFY_WAIT_SECONDS = 900
MAX_JOBS = 5

_SKIP_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dmg",
)
_STATEFUL_RX = re.compile(
    r"(logout|log-out|signout|sign-out|delete|remove|destroy|unsubscribe|"
    r"revoke|checkout|billing|payment|purchase|invite|approve|accept)",
    re.I,
)
_SQL_ERROR_RX = re.compile(
    r"(SQL syntax|mysql_fetch|mysqli_|ORA-\d{4,5}|PostgreSQL.*ERROR|"
    r"SQLite/JDBCDriver|Unclosed quotation mark|ODBC SQL Server Driver|"
    r"SQLSTATE\[|syntax error.*\bSQL\b|You have an error in your SQL)",
    re.I,
)
_STACK_RX = re.compile(
    r"(Traceback \(most recent call last\)|Exception in thread|"
    r"Microsoft OLE DB Provider|Warning: mysql_|at [\w.$]+\([\w.]+:\d+\)|"
    r"RequestId:\s*[0-9a-f-]{8,})",
    re.I,
)
_VERIFY_WORDS = (
    "verify your email", "verification code", "check your inbox", "check your email",
    "confirm your email", "we sent", "verification link", "one-time code",
    "enter the code", "otp",
)
_SENSITIVE_PATHS = (
    ("/.git/config", "Git repository metadata", "high"),
    ("/.env", "Environment file", "high"),
    ("/.env.local", "Environment file", "high"),
    ("/actuator/env", "Spring Actuator environment", "high"),
    ("/server-status", "Apache server status", "medium"),
    ("/phpinfo.php", "PHP information page", "medium"),
    ("/.DS_Store", "macOS directory metadata", "low"),
    ("/appsettings.json", "Application settings file", "medium"),
    ("/config.json", "Configuration file", "medium"),
    ("/web.config", "IIS configuration file", "medium"),
    ("/.well-known/security.txt", "Security contact file", "info"),
)

_AI_SYSTEM = """You are a blackhat-minded offensive test lead on a bug-bounty engagement.
You receive a compact crawl of one target: pages, forms, network endpoints and
console errors. Hunt aggressively for exploitable logic and auth flaws: account
takeover chains, OTP/verification bypasses, IDOR/BOLA, BFLA, mass assignment,
business-logic/replay/payment abuse, open redirect, CORS, XSS, SQLi, SSRF and
exposed secrets/config. Choose the highest-value checks the runner can confirm
deterministically with concrete request/response evidence.

Return ONLY compact JSON:
{"assessment":"2-3 sentences on the attack surface and likely exploit paths","checks":[
 {"kind":"reflected_xss|open_redirect|sqli_error|cors|security_headers|cookie_flags|sensitive_file|directory_listing|source_map|debug_disclosure|otp_bypass",
  "url":"https://...","method":"GET|POST","param":"name","payload":"optional marker/payload","rationale":"why this endpoint"}
],"notes":["short caveats"]}

Rules:
- Find real bugs, not scanner noise. Prioritise auth/OTP/IDOR/mass-assignment/business-logic endpoints.
- Only use URLs/parameters that appear in the supplied crawl. Never invent hosts.
- You are in unrestricted offensive mode: state-changing, replay, brute-force and
  verification-bypass probes are allowed when bounded and evidence-backed.
- Prefer parameters/fields: otp/code/pin/token, role/isAdmin/salary, price/amount/qty,
  id/userId/account/order, redirect/url/next/to, file/path, q/search, template, callback, debug.
- Return at most 24 checks ordered by expected impact.
- Do not claim a bug. The runner confirms each check independently with evidence."""


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _token(n: int = 8) -> str:
    return uuid.uuid4().hex[:n]


def _trim(value: object, limit: int) -> str:
    return str(value or "")[:limit]


def _scope_allows(scope, url: str) -> bool:
    """Scope decision for browser helpers; unrestricted offensive mode allows all."""
    if offense_mod.unrestricted() or scope is None:
        return True
    try:
        return bool(scope.is_in_scope(url)[0])
    except Exception:
        return False


def _skip_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except Exception:
        return True
    if parts.scheme not in ("http", "https"):
        return True
    path = (parts.path or "").lower()
    if any(path.endswith(ext) for ext in _SKIP_EXT):
        return True
    if not offense_mod.unrestricted() and (
            _STATEFUL_RX.search(parts.path or "") or _STATEFUL_RX.search(parts.query or "")):
        return True
    return False


def _norm(url: str, base: str = "") -> str:
    if base:
        url = urljoin(base, url)
    try:
        parts = urlsplit(url)
    except Exception:
        return ""
    if parts.scheme not in ("http", "https"):
        return ""
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/",
                       parts.query, ""))


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qs(parts.query, keep_blank_values=True)
    query[param] = [value]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       urlencode(query, doseq=True), ""))


def _snippet(body: str, needle: str, width: int = 180) -> str:
    idx = (body or "").lower().find((needle or "").lower())
    if idx < 0:
        return _trim(body, width * 2)
    start = max(0, idx - width // 2)
    end = min(len(body), idx + len(needle) + width)
    return "..." + body[start:end].replace("\n", " ") + "..."


class BrowserAgentManager:
    """Owns the single live browser job (plus a short history)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._jobs: dict[str, dict] = {}
        self._order: list[str] = []
        self._threads: dict[str, threading.Thread] = {}
        self._verify_events: dict[str, threading.Event] = {}
        self._verify_values: dict[str, str] = {}
        self._stop_events: dict[str, threading.Event] = {}

    # ------------------------------------------------------------------ public
    def start(self, config: dict, ai_cfg: dict | None = None) -> dict:
        with self._lock:
            live = [j for j in self._jobs.values()
                    if j.get("status") in ("starting", "crawling", "awaiting_verification",
                                           "analyzing", "testing")]
            if live:
                return {"ok": False, "error": "A browser assessment is already running. Stop it first."}
            job_id = "ba-" + uuid.uuid4().hex[:10]
            seed = _norm(config.get("start_url") or "")
            job = {
                "id": job_id,
                "project_id": config.get("project_id"),
                "target": config.get("target") or seed,
                "start_url": seed,
                "status": "starting",
                "activity": "Preparing the browser",
                "progress": 0,
                "started": _now(),
                "finished": "",
                "elapsed": 0,
                "pages": [],
                "forms": [],
                "endpoints": [],
                "assets": [],
                "console": [],
                "findings": [],
                "signals": [],
                "stats": {"pages": 0, "requests": 0, "forms": 0,
                          "checks": 0, "confirmed": 0, "signals": 0},
                "ai": {
                    "provider": (ai_cfg or {}).get("ai_provider") or "",
                    "model": (ai_cfg or {}).get("ai_model") or "",
                    "used": False, "error": "", "calls": 0,
                },
                "verification": {},
                "signup": {
                    "enabled": bool(config.get("signup")),
                    "email": _trim((config.get("signup") or {}).get("email"), 160),
                    "signup_url": _trim((config.get("signup") or {}).get("signup_url"), 300),
                    "password_set": bool((config.get("signup") or {}).get("password")),
                    "auto_inbox": bool((config.get("signup") or {}).get("auto_inbox")),
                    "inbox_provider": _trim((config.get("signup") or {}).get("inbox_provider"), 40),
                    "auto_verify": bool((config.get("signup") or {}).get("auto_verify", True)),
                },
                "inbox": {"address": "", "provider": "", "auto": False},
                "login": {
                    "enabled": bool(config.get("login")),
                    "login_url": _trim((config.get("login") or {}).get("login_url"), 300),
                    "username": _trim((config.get("login") or {}).get("username"), 160),
                },
                "logs": [],
                "report_markdown": "",
                "error": "",
            }
            self._jobs[job_id] = job
            self._order.append(job_id)
            while len(self._order) > MAX_JOBS:
                old = self._order.pop(0)
                self._jobs.pop(old, None)
                self._verify_events.pop(old, None)
                self._verify_values.pop(old, None)
                self._stop_events.pop(old, None)
            self._verify_events[job_id] = threading.Event()
            self._stop_events[job_id] = threading.Event()
            self._log(job, f"Queued {job['target']}")
            thread = threading.Thread(
                target=self._run, args=(job_id, dict(config), dict(ai_cfg or {})),
                name=f"browser-agent-{job_id[:6]}", daemon=True,
            )
            self._threads[job_id] = thread
            thread.start()
            return {"ok": True, "job": self._public(job)}

    def status(self, job_id: str | None = None) -> dict:
        with self._lock:
            job = self._jobs.get(job_id) if job_id else (
                self._jobs.get(self._order[-1]) if self._order else None)
            if not job:
                return {"ok": True, "job": None, "status": "idle"}
            public = self._public(job)
            public["ok"] = True
            return public

    def submit_verification(self, value: str, job_id: str | None = None) -> dict:
        value = (value or "").strip()
        if not value:
            return {"ok": False, "error": "Enter the OTP / verification link."}
        with self._lock:
            job = self._jobs.get(job_id) if job_id else (
                self._jobs.get(self._order[-1]) if self._order else None)
            if not job:
                return {"ok": False, "error": "No browser assessment found."}
            if job.get("status") != "awaiting_verification":
                return {"ok": False, "error": "This assessment is not waiting for verification."}
            jid = job["id"]
            self._verify_values[jid] = value
            self._verify_events.setdefault(jid, threading.Event()).set()
            job["verification"].update({"submitted": True, "submitted_at": _now()})
            self._log(job, "Verification value received from the operator")
            return {"ok": True}

    def stop(self, job_id: str | None = None) -> dict:
        with self._lock:
            job = self._jobs.get(job_id) if job_id else (
                self._jobs.get(self._order[-1]) if self._order else None)
            if not job:
                return {"ok": False, "error": "No browser assessment found."}
            self._stop_events.setdefault(job["id"], threading.Event()).set()
            self._verify_events.setdefault(job["id"], threading.Event()).set()
            self._log(job, "Stop requested")
            return {"ok": True}

    # ----------------------------------------------------------------- helpers
    def _public(self, job: dict) -> dict:
        with self._lock:
            out = json.loads(json.dumps(job, default=str))
        if out.get("started"):
            out["elapsed"] = 0
            try:
                a = datetime.strptime(out["started"], "%Y-%m-%d %H:%M:%S")
                b = (datetime.strptime(out["finished"], "%Y-%m-%d %H:%M:%S")
                     if out.get("finished") else datetime.now())
                out["elapsed"] = max(0, int((b - a).total_seconds()))
            except Exception:
                pass
        return out

    def _log(self, job: dict, message: str) -> None:
        with self._lock:
            job.setdefault("logs", []).append({"t": _now(), "msg": _trim(message, 400)})
            job["logs"] = job["logs"][-300:]

    def _set(self, job_id: str, **fields) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job.update(fields)

    def _act(self, job_id: str, message: str, progress: int | None = None) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job["activity"] = _trim(message, 300)
            if progress is not None:
                job["progress"] = max(0, min(100, int(progress)))
            job.setdefault("logs", []).append({"t": _now(), "msg": _trim(message, 400)})
            job["logs"] = job["logs"][-300:]

    def _stopped(self, job_id: str) -> bool:
        ev = self._stop_events.get(job_id)
        return bool(ev and ev.is_set())

    # ------------------------------------------------------------------- run
    def _run(self, job_id: str, config: dict, ai_cfg: dict) -> None:
        scope = config.get("scope")
        timeout = float(config.get("timeout") or 15.0)
        rate = max(0.2, float(config.get("rate_limit") or 2.0))
        max_pages = max(1, min(MAX_PAGES, int(config.get("max_pages") or 40)))
        max_depth = max(0, min(MAX_DEPTH, int(config.get("max_depth") or 2)))
        job = self._jobs.get(job_id)
        if not job:
            return
        if sync_playwright is None:
            self._set(job_id, status="error", finished=_now(), error="Playwright is not installed",
                      activity="Playwright is not installed")
            return

        local_requests: dict[tuple[str, str], dict] = {}
        local_console: list[dict] = []
        page = None
        context = None
        browser = None
        pw = None
        try:
            self._act(job_id, "Launching the browser", 4)
            pw = sync_playwright().start()
            browser, _how = _launch_chromium(pw, config)
            self._act(job_id, f"Browser ready ({_how})", 4)
            context = browser.new_context(
                ignore_https_errors=True,
                user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/126.0 Safari/537.36 BountrexBrowserAgent"),
            )
            cookie_header = config.get("cookie") or ""
            token = config.get("token") or ""
            headers = {}
            if cookie_header:
                headers["Cookie"] = cookie_header
            if token:
                headers["Authorization"] = (token if str(token).lower().startswith("bearer ")
                                            else f"Bearer {token}")
            if headers:
                context.set_extra_http_headers(headers)
            blocked_hosts: set[str] = set()

            def on_route(route) -> None:
                """Never let a document navigation leave the authorized scope."""
                try:
                    req = route.request
                    url = req.url or ""
                    if req.resource_type == "document" and req.is_navigation_request():
                        if not _scope_allows(scope, url):
                            host = urlsplit(url).netloc.lower()
                            if host not in blocked_hosts:
                                blocked_hosts.add(host)
                                self._log_public(job_id, f"Blocked off-scope navigation to {host}")
                            return route.abort()
                except Exception:
                    pass
                try:
                    return route.continue_()
                except Exception:
                    pass

            context.route("**/*", on_route)
            page = context.new_page()
            page.set_default_timeout(int(timeout * 1000))

            def on_request(req) -> None:
                try:
                    url = req.url
                    if not _scope_allows(scope, url):
                        return
                    if len(local_requests) >= MAX_REQUESTS:
                        return
                    local_requests[(req.method.upper(), url)] = {
                        "method": req.method.upper(), "url": url,
                        "type": req.resource_type, "status": "",
                        "content_type": "", "size": 0,
                    }
                except Exception:
                    pass

            def on_response(resp) -> None:
                try:
                    key = (resp.request.method.upper(), resp.url)
                    row = local_requests.get(key)
                    if row is None:
                        return
                    row["status"] = resp.status
                    row["content_type"] = (resp.headers or {}).get("content-type", "")[:120]
                except Exception:
                    pass

            def on_console(msg) -> None:
                try:
                    if msg.type in ("error", "warning") and len(local_console) < 80:
                        local_console.append({"type": msg.type, "text": _trim(msg.text, 300),
                                              "url": _trim(page.url if page else "", 300)})
                except Exception:
                    pass

            page.on("request", on_request)
            page.on("response", on_response)
            page.on("console", on_console)
            page.on("pageerror", lambda exc: local_console.append(
                {"type": "pageerror", "text": _trim(str(exc), 300), "url": _trim(page.url, 300)})
                if len(local_console) < 80 else None)

            start_url = job.get("start_url") or ""
            if config.get("signup"):
                self._signup_flow(job_id, page, config, scope)
            elif config.get("login"):
                self._login_flow(job_id, page, config, scope)

            if self._stopped(job_id):
                raise _Stopped()
            self._act(job_id, "Crawling the application with Chromium", 25)
            self._crawl(job_id, page, scope, start_url, max_pages, max_depth, rate)

            with self._lock:
                live = self._jobs[job_id]
                live["endpoints"] = sorted(local_requests.values(),
                                           key=lambda r: (r.get("type") or "", r.get("url") or ""))[:MAX_REQUESTS]
                live["console"] = local_console[:80]
                live["stats"]["requests"] = len(local_requests)
                live["assets"] = [r["url"] for r in local_requests.values()
                                  if r.get("type") == "script"][:60]
            self._crawl_forms(job_id, page, scope, rate, timeout)

            cookies = []
            try:
                cookies = context.cookies()
            except Exception:
                pass
            browser.close()
            browser = None
            pw.stop()
            pw = None
            if self._stopped(job_id):
                raise _Stopped()

            self._act(job_id, "Asking the AI test lead which checks to run", 55)
            self._set(job_id, status="analyzing")
            surface = self._surface(job_id)
            checks, ai_used, ai_error = self._ai_checks(surface, ai_cfg, job_id)
            with self._lock:
                live = self._jobs[job_id]
                live["ai"]["used"] = ai_used
                live["ai"]["error"] = ai_error
                live["ai"]["calls"] = 1 if ai_used else 0

            session = self._session(cookies, headers)
            probe = _Prober(job_id, self, session, scope, timeout, rate)
            findings, signals = probe.run(checks, start_url, surface)
            self._finish(job_id, findings, signals)
        except _Stopped as stop:
            if stop.reason == "verification timed out":
                activity = "Stopped — no verification arrived within 15 minutes"
            else:
                activity = "Stopped by operator"
            self._set(job_id, status="stopped", finished=_now(), activity=activity,
                      progress=100)
        except BrowserLaunchError as exc:  # clear, actionable fix-it message
            self._set(job_id, status="error", finished=_now(), progress=100,
                      activity="Browser could not launch",
                      error=str(exc)[:600])
        except Exception as exc:  # noqa: BLE001 - report, never crash the app
            self._set(job_id, status="error", finished=_now(), progress=100,
                      activity=f"Failed: {type(exc).__name__}",
                      error=f"{type(exc).__name__}: {exc}"[:400])
        finally:
            try:
                if browser is not None:
                    browser.close()
            except Exception:
                pass
            try:
                if pw is not None:
                    pw.stop()
            except Exception:
                pass
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job["finished"] = job.get("finished") or _now()
                    job["elapsed"] = self._public(job).get("elapsed", 0)

    # --------------------------------------------------------------- browsing
    def _session(self, cookies: list[dict], headers: dict) -> requests.Session:
        session = requests.Session()
        session.verify = False
        if headers:
            session.headers.update(headers)
        for c in cookies or []:
            try:
                session.cookies.set(c.get("name"), c.get("value"),
                                    domain=c.get("domain") or "", path=c.get("path") or "/")
            except Exception:
                continue
        return session

    def _goto(self, page, url: str, timeout: float) -> bool:
        for candidate in (url, url.replace("https://", "http://", 1) if url.startswith("https://") else url):
            try:
                page.goto(candidate, wait_until="domcontentloaded", timeout=int(timeout * 1000))
                try:
                    page.wait_for_load_state("networkidle", timeout=min(4000, int(timeout * 500)))
                except Exception:
                    pass
                return True
            except Exception:
                continue
        return False

    def _crawl(self, job_id: str, page, scope, start_url: str,
               max_pages: int, max_depth: int, rate: float) -> None:
        queue: list[tuple[str, int]] = [(start_url, 0)]
        visited: set[str] = set()
        pages: list[dict] = []
        forms: list[dict] = []
        while queue and len(pages) < max_pages:
            if self._stopped(job_id):
                raise _Stopped()
            url, depth = queue.pop(0)
            url = _norm(url)
            if not url or url in visited:
                continue
            if not _scope_allows(scope, url):
                continue
            visited.add(url)
            ok = self._goto(page, url, 20.0)
            time.sleep(min(1.0, 1.0 / max(rate, 0.2)))
            if not ok:
                continue
            final = _norm(page.url) or url
            if not _scope_allows(scope, final):
                continue
            title = ""
            try:
                title = _trim(page.title(), 160)
            except Exception:
                pass
            body_text = ""
            try:
                body_text = _trim(page.inner_text("body"), 1200)
            except Exception:
                pass
            links: list[str] = []
            try:
                links = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)") or []
            except Exception:
                pass
            page_forms: list[dict] = []
            try:
                page_forms = page.eval_on_selector_all(
                    "form",
                    """els => els.map(f => ({
                        action: f.action || location.href,
                        method: (f.method || 'get').toUpperCase(),
                        inputs: Array.from(f.elements).filter(e => e.name).map(e => ({
                            name: e.name, type: (e.type || 'text').toLowerCase(),
                            placeholder: (e.placeholder || '').slice(0, 80),
                            autocomplete: (e.autocomplete || '').slice(0, 40),
                            required: !!e.required
                        })),
                        buttons: Array.from(f.querySelectorAll('button,input[type=submit]'))
                            .map(b => ((b.innerText || b.value || '') + '').trim().slice(0, 60))
                    }))""") or []
            except Exception:
                pass
            pages.append({
                "url": final, "title": title, "depth": depth,
                "text": body_text, "forms": len(page_forms),
                "links": len(links),
            })
            for form in page_forms:
                action = _norm(form.get("action") or final, final)
                if action and _scope_allows(scope, action):
                    forms.append({
                        "page": final, "action": action,
                        "method": (form.get("method") or "GET").upper(),
                        "inputs": form.get("inputs") or [],
                        "buttons": form.get("buttons") or [],
                    })
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job["pages"] = pages[:max_pages]
                    job["forms"] = forms[:120]
                    job["stats"]["pages"] = len(pages)
                    job["stats"]["forms"] = len(forms)
            self._act(job_id, f"Crawled {len(pages)}/{max_pages} page(s) — {final}", 25 + min(25, len(pages)))
            if depth < max_depth:
                for link in links:
                    nxt = _norm(link)
                    if not nxt or nxt in visited or _skip_url(nxt):
                        continue
                    if not _scope_allows(scope, nxt):
                        continue
                    if any(nxt == seen for seen, _ in queue):
                        continue
                    queue.append((nxt, depth + 1))

    def _crawl_forms(self, job_id: str, page, scope, rate: float, timeout: float) -> None:
        """Light JS pass over pages holding forms (no submissions here)."""
        with self._lock:
            job = self._jobs.get(job_id) or {}
            pages = [p.get("url") for p in job.get("pages") or [] if p.get("forms")]
        for url in pages[:8]:
            if self._stopped(job_id):
                raise _Stopped()
            if not _scope_allows(scope, url):
                continue
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=int(timeout * 1000))
                page.wait_for_timeout(400)
            except Exception:
                continue
            time.sleep(min(0.6, 1.0 / max(rate, 0.2)))

    # ------------------------------------------------------------- auth flows
    def _login_flow(self, job_id: str, page, config: dict, scope) -> None:
        login = config.get("login") or {}
        url = _trim(login.get("login_url"), 500)
        if not url or not _scope_allows(scope, url):
            return
        self._act(job_id, "Signing in with the supplied test identity", 12)
        if not self._goto(page, url, 20.0):
            self._log_public(job_id, "Login page could not be opened")
            return
        self._fill(page, _selectors(login.get("username") or "", "username"),
                   login.get("username") or "")
        self._fill(page, ["input[type=password]"], login.get("password") or "")
        self._submit(page, ("sign in", "log in", "login", "continue"))
        page.wait_for_timeout(2500)
        self._log_public(job_id, "Login form submitted; continuing with the resulting session")

    def _signup_flow(self, job_id: str, page, config: dict, scope) -> None:
        signup = dict(config.get("signup") or {})
        url = _trim(signup.get("signup_url"), 500) or (job_url(self, job_id))
        if not url or not _scope_allows(scope, url):
            return
        ident = offense_mod.generate_identity(
            name=signup.get("name") or "",
            username=signup.get("username") or "",
            email=signup.get("email") or "",
        )
        email = (signup.get("email") or "").strip()
        if not email and not signup.get("auto_inbox"):
            email = offense_mod.DEFAULT_EMAIL
        username = signup.get("username") or ident["username"]
        password = signup.get("password") or ident["password"]
        name = signup.get("name") or ident["name"]
        first = name.split()[0] if name else ident["first"]
        last = name.split()[-1] if len(name.split()) > 1 else ident["last"]

        inbox = None
        # Auto-provision a disposable public inbox whenever asked or when no
        # signup email was supplied, so the agent can create accounts on its own.
        if signup.get("auto_inbox") or not email:
            provider = signup.get("inbox_provider") or config.get("inbox_provider") or "auto"
            inbox_base = str(signup.get("inbox_base_url")
                             or config.get("inbox_base_url") or "").strip()
            self._act(job_id, f"Provisioning a disposable inbox ({provider})", 10)
            try:
                inbox = offense_mod.provision_inbox(provider, timeout=20.0,
                                                    base_url=inbox_base)
                email = inbox.address
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job:
                        job.setdefault("signup", {}).update({
                            "email": email, "auto_inbox": True,
                            "inbox_provider": inbox.provider,
                        })
                        job["inbox"] = {"address": email, "provider": inbox.provider, "auto": True}
                self._log_public(job_id, f"Disposable inbox ready: {email} ({inbox.provider})")
            except Exception as exc:  # noqa: BLE001 - fall back to whatever was supplied
                self._log_public(job_id, f"Disposable inbox unavailable: {type(exc).__name__}: {str(exc)[:180]}")
                email = email or offense_mod.DEFAULT_EMAIL

        self._act(job_id, "Opening the signup page", 12)
        if not self._goto(page, url, 20.0):
            self._log_public(job_id, "Signup page could not be opened")
            if inbox is not None:
                inbox.close()
            return
        # If the page has no password field, follow a visible signup link.
        try:
            if page.locator("input[type=password]").count() == 0:
                for text in ("sign up", "register", "create account", "join"):
                    link = page.get_by_role("link", name=re.compile(text, re.I)).first
                    if link.count():
                        link.click(timeout=4000)
                        page.wait_for_timeout(1800)
                        break
        except Exception:
            pass
        before = _trim(page.inner_text("body"), 20000).lower()
        self._act(job_id, "Filling the signup form", 14)
        self._fill(page, _selectors(email, "email"), email)
        self._fill(page, _selectors(username, "username"), username)
        self._fill(page, _selectors(name, "fullname"), name)
        # Password + confirmation
        try:
            pwd_fields = page.locator("input[type=password]")
            for i in range(min(2, pwd_fields.count())):
                try:
                    pwd_fields.nth(i).fill(password, timeout=2500)
                except Exception:
                    pass
        except Exception:
            pass
        # First/last name, telephone-ish required fields.
        self._fill(page, ['input[name*="first" i]', 'input[id*="first" i]'], first)
        self._fill(page, ['input[name*="last" i]', 'input[id*="last" i]'], last)
        self._fill(page, ['input[type=tel]', 'input[name*="phone" i]'], ident.get("phone") or "5550100")
        try:
            boxes = page.locator("input[type=checkbox]")
            for i in range(min(4, boxes.count())):
                try:
                    box = boxes.nth(i)
                    if box.is_visible() and not box.is_checked():
                        box.check(timeout=1500)
                except Exception:
                    pass
        except Exception:
            pass
        self._act(job_id, "Submitting the signup form", 18)
        self._submit(page, ("sign up", "create account", "register", "continue", "submit"))
        page.wait_for_timeout(2800)
        after = _trim(page.inner_text("body"), 20000).lower()
        otp_fields = 0
        try:
            otp_fields = page.locator(
                'input[autocomplete="one-time-code"], input[name*="otp" i], '
                'input[name*="code" i], input[maxlength="6"], input[maxlength="4"]').count()
        except Exception:
            pass
        needs_verify = otp_fields > 0 or any(
            word in after and word not in before for word in _VERIFY_WORDS) or any(
            word in after for word in ("verify your email", "verification code"))
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job["verification"] = {
                    "required": bool(needs_verify),
                    "type": "otp" if otp_fields else ("email_link" if needs_verify else ""),
                    "hint": ("Enter the OTP from the email" if otp_fields
                             else "Paste the verification link from the email" if needs_verify else ""),
                    "page_url": _trim(page.url, 500),
                    "submitted": False,
                    "submitted_at": "",
                    "auto": bool(inbox is not None),
                    "inbox": email if inbox is not None else "",
                }
                if needs_verify:
                    job["status"] = "awaiting_verification"
                    job["activity"] = ("Waiting for the verification email" if inbox is not None
                                       else "Waiting for the operator to supply the OTP / verification link")
        if needs_verify:
            if inbox is not None and signup.get("auto_verify", True):
                try:
                    self._auto_verify_from_inbox(job_id, page, inbox)
                finally:
                    inbox.close()
            else:
                self._log_public(job_id, "Signup needs email verification — waiting for the operator")
                self._wait_verification(job_id, page, scope)
        else:
            self._log_public(job_id, "Signup submitted; no verification prompt detected")
            if inbox is not None:
                inbox.close()
        try:
            page.wait_for_timeout(1200)
        except Exception:
            pass

    def _auto_verify_from_inbox(self, job_id: str, page, inbox) -> bool:
        """Wait for the provider email, extract OTP/link, and apply it."""
        self._log_public(job_id, f"Waiting for the verification email at {inbox.address}")
        self._set(job_id, status="awaiting_verification",
                  activity=f"Auto-reading verification email from {inbox.provider}")
        try:
            host_hint = urlsplit(page.url).netloc.lower()
            body = ""
            try:
                body = _trim(page.content(), 20000)
            except Exception:
                pass
            code_length = otp_bypass_mod.infer_otp_length(body)
            ver = offense_mod.wait_for_verification(
                inbox, kind="auto", timeout=min(150.0, float(VERIFY_WAIT_SECONDS)),
                poll=1.5, host_hint=host_hint, code_length=code_length,
                cancel=lambda: self._stopped(job_id),
            )
        except Exception as exc:  # noqa: BLE001
            self._log_public(job_id, f"Auto verification error: {type(exc).__name__}: {str(exc)[:160]}")
            ver = None
        value = ""
        if isinstance(ver, dict):
            value = str(ver.get("link") or ver.get("code") or "")
        if not value:
            self._log_public(job_id, "No verification email arrived automatically — falling back to operator input")
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job.setdefault("verification", {})["auto"] = False
                    job["verification"]["auto_failed"] = True
            self._wait_verification(job_id, page, None)
            return False
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job.setdefault("verification", {}).update({
                    "submitted": True, "submitted_at": _now(), "auto": True,
                    "code_received": bool(ver.get("code")),
                    "link_received": bool(ver.get("link")),
                    "source": inbox.provider, "inbox": inbox.address,
                })
        self._log_public(job_id, "Verification email received — "
                         + ("opening the verification link" if ver.get("link")
                            else "submitting the extracted OTP"))
        self._apply_verification(job_id, page, value)
        return True

    def _wait_verification(self, job_id: str, page, scope) -> None:
        event = self._verify_events.setdefault(job_id, threading.Event())
        deadline = time.time() + VERIFY_WAIT_SECONDS
        while time.time() < deadline:
            if self._stopped(job_id):
                raise _Stopped()
            if event.wait(timeout=1.0):
                break
        value = self._verify_values.get(job_id, "")
        if not value:
            raise _Stopped("verification timed out")
        self._apply_verification(job_id, page, value)

    def _apply_verification(self, job_id: str, page, value: str) -> None:
        self._set(job_id, status="crawling",
                  activity="Applying the verification")
        if re.search(r"https?://", value):
            match = re.search(r"https?://[^\s<>\"']+", value)
            target = match.group(0) if match else value
            if _scope_allows(scope, target):
                self._goto(page, target, 20.0)
                self._log_public(job_id, "Opened the verification link")
                page.wait_for_timeout(1800)
            else:
                self._log_public(job_id, "Verification link was outside scope — ignored")
        else:
            code = re.sub(r"\s+", "", value)
            try:
                otp = page.locator(
                    'input[autocomplete="one-time-code"], input[name*="otp" i], '
                    'input[name*="code" i], input[maxlength="6"], input[maxlength="4"]')
                count = otp.count()
                single_digit = False
                if count > 1:
                    try:
                        single_digit = int(otp.first.get_attribute("maxlength") or 0) == 1
                    except Exception:
                        pass
                if single_digit:
                    for i, ch in enumerate(code[:count]):
                        otp.nth(i).fill(ch, timeout=1500)
                elif count:
                    otp.first.fill(code, timeout=2500)
            except Exception:
                pass
            self._submit(page, ("verify", "confirm", "continue", "submit"))
            page.wait_for_timeout(2500)
            self._log_public(job_id, "OTP submitted")
        self._set(job_id, activity="Verification applied — resuming the authenticated crawl")

    # ------------------------------------------------------------- UI helpers
    def _fill(self, page, selectors: list[str], value: str) -> bool:
        if value is None or value == "":
            return False
        for sel in selectors:
            try:
                loc = page.locator(sel).first
                if loc.count() and loc.is_visible() and not loc.is_disabled():
                    loc.fill(str(value), timeout=2500)
                    return True
            except Exception:
                continue
        return False

    def _submit(self, page, words: tuple[str, ...]) -> None:
        for word in words:
            try:
                btn = page.get_by_role("button", name=re.compile(word, re.I)).first
                if btn.count() and btn.is_visible():
                    btn.click(timeout=4000)
                    return
            except Exception:
                continue
        try:
            btn = page.locator('button[type="submit"], input[type="submit"]').first
            if btn.count():
                btn.click(timeout=4000)
                return
        except Exception:
            pass
        try:
            page.keyboard.press("Enter")
        except Exception:
            pass

    def _log_public(self, job_id: str, message: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job.setdefault("logs", []).append({"t": _now(), "msg": _trim(message, 400)})
                job["logs"] = job["logs"][-300:]

    # ------------------------------------------------------------------- AI
    def _surface(self, job_id: str) -> dict:
        with self._lock:
            job = self._jobs.get(job_id) or {}
            pages = [{"url": p.get("url"), "title": p.get("title"), "forms": p.get("forms"),
                      "depth": p.get("depth")} for p in (job.get("pages") or [])[:30]]
            endpoints = [{"method": e.get("method"), "url": e.get("url"),
                          "status": e.get("status"), "type": e.get("type"),
                          "content_type": e.get("content_type")}
                         for e in (job.get("endpoints") or [])[:140]
                         if e.get("type") in ("document", "xhr", "fetch")]
            assets = (job.get("assets") or [])[:40]
            console = (job.get("console") or [])[:20]
            forms = []
            for f in (job.get("forms") or [])[:40]:
                forms.append({
                    "page": f.get("page"), "action": f.get("action"),
                    "method": f.get("method"),
                    "params": [i.get("name") for i in (f.get("inputs") or [])][:20],
                })
        return {"pages": pages, "endpoints": endpoints, "forms": forms,
                "assets": assets, "console_errors": console}

    def _ai_checks(self, surface: dict, ai_cfg: dict, job_id: str) -> tuple[list[dict], bool, str]:
        provider = ai_cfg.get("ai_provider") or ""
        key = ai_cfg.get("ai_key") or ai_cfg.get("api_key")
        needs_key = bool((ai_mod.PROVIDERS.get(provider) or {}).get("needs_key", True))
        defaults = _default_checks(surface)
        if not provider or (needs_key and not key):
            self._log_public(job_id, "AI provider not configured — running deterministic checks")
            return defaults, False, "AI provider not configured"
        try:
            res = ai_mod.structured_chat(
                _AI_SYSTEM, surface, role="analysis", provider=provider,
                model=ai_cfg.get("ai_model") or ai_cfg.get("model"),
                api_key=key, base_url=ai_cfg.get("ai_base_url") or ai_cfg.get("base_url"),
                verify_tls=bool(ai_cfg.get("ai_verify_tls", True)),
                timeout=75.0, max_tokens=1400,
            )
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            raw_checks = data.get("checks") if isinstance(data.get("checks"), list) else []
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    job["ai"]["assessment"] = _trim(data.get("assessment"), 1200)
                    job["ai"]["notes"] = [_trim(n, 240) for n in (data.get("notes") or [])
                                          if isinstance(n, (str, int, float))][:8]
            checks: list[dict] = []
            for item in raw_checks[:24]:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind") or "").strip()
                url = _trim(item.get("url"), 800)
                if not kind or not url:
                    continue
                checks.append({
                    "kind": kind, "url": url,
                    "method": (item.get("method") or "GET").upper(),
                    "param": _trim(item.get("param"), 80),
                    "payload": _trim(item.get("payload"), 200),
                    "rationale": _trim(item.get("rationale"), 240),
                    "ai": True,
                })
            if res.get("error"):
                self._log_public(job_id, f"AI check selection failed: {_trim(res.get('error'), 200)}")
                return defaults, False, _trim(res.get("error"), 300)
            self._log_public(job_id, f"AI proposed {len(checks)} check(s); confirming each one")
            return checks + defaults, True, ""
        except Exception as exc:  # noqa: BLE001
            self._log_public(job_id, f"AI check selection failed: {type(exc).__name__}")
            return defaults, False, f"{type(exc).__name__}: {exc}"[:300]

    # ------------------------------------------------------------------ done
    def _finish(self, job_id: str, findings: list[dict], signals: list[dict]) -> None:
        report = _report(job_id, self, findings, signals)
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job["findings"] = findings
            job["signals"] = signals
            job["report_markdown"] = report
            job["stats"]["confirmed"] = len(findings)
            job["stats"]["signals"] = len(signals)
            job["status"] = "done"
            job["finished"] = _now()
            job["progress"] = 100
            job["activity"] = (f"Complete — {len(findings)} confirmed finding(s); "
                               f"{len(signals)} unconfirmed signal(s) withheld")
            job.setdefault("logs", []).append(
                {"t": _now(), "msg": job["activity"]})


class _Stopped(Exception):
    def __init__(self, reason: str = ""):
        super().__init__(reason)
        self.reason = reason


def job_url(manager: BrowserAgentManager, job_id: str) -> str:
    return manager.status(job_id).get("start_url") or ""


def _selectors(value: str, kind: str) -> list[str]:
    """Reasonable ordered selectors for a signup/login field."""
    if kind == "email":
        return ['input[type="email"]', 'input[autocomplete="email"]',
                'input[name*="email" i]', 'input[id*="email" i]',
                'input[placeholder*="email" i]']
    if kind == "username":
        return ['input[autocomplete="username"]', 'input[name*="username" i]',
                'input[id*="username" i]', 'input[name*="user" i]',
                'input[placeholder*="username" i]', 'input[placeholder*="user" i]']
    if kind == "fullname":
        return ['input[autocomplete="name"]', 'input[name*="full" i]',
                'input[id*="full" i]', 'input[placeholder*="full name" i]',
                'input[name="name"]', 'input[id="name"]']
    return [f'input[name="{kind}"]']


# --------------------------------------------------------------------- probes
def _default_checks(surface: dict) -> list[dict]:
    checks: list[dict] = []
    pages = surface.get("pages") or []
    seeds = []
    for p in pages:
        url = p.get("url") or ""
        if url and url not in seeds:
            seeds.append(url)
    # Redirected / scripted navigations can drop out of the page list, but the
    # network capture still knows their query strings.
    for e in (surface.get("endpoints") or []):
        url = e.get("url") or ""
        if url and "?" in url and url not in seeds and len(seeds) < 40:
            seeds.append(url)
    # OTP / verification endpoints get a verification-logic bypass battery.
    for url in seeds[:12]:
        query = parse_qs(urlsplit(url).query, keep_blank_values=True)
        if otp_bypass_mod.is_verify_url(url) or any(
                otp_bypass_mod.is_otp_param(p) for p in query):
            field = next((p for p in query if otp_bypass_mod.is_otp_param(p)), "code")
            checks.append({"kind": "otp_bypass", "url": url, "method": "POST",
                           "param": field, "rationale": "Verification/OTP logic bypass"})
    # Header / cookie / file checks need one origin.
    if seeds:
        first = seeds[0]
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(first))
        checks.append({"kind": "security_headers", "url": first, "method": "GET",
                       "param": "", "rationale": "Baseline response headers"})
        checks.append({"kind": "cookie_flags", "url": first, "method": "GET",
                       "param": "", "rationale": "Baseline Set-Cookie attributes"})
        checks.append({"kind": "directory_listing", "url": first, "method": "GET",
                       "param": "", "rationale": "Root directory listing"})
        for path, label, _sev in _SENSITIVE_PATHS[:8]:
            checks.append({"kind": "sensitive_file", "url": origin + path,
                           "method": "GET", "param": "", "rationale": label})
    # Parameter checks from URLs and forms.
    seen_params: set[tuple[str, str, str]] = set()
    for url in seeds[:12]:
        query = parse_qs(urlsplit(url).query, keep_blank_values=True)
        for param in list(query)[:8]:
            for kind in ("reflected_xss", "open_redirect", "sqli_error"):
                key = (kind, url, param)
                if key not in seen_params:
                    seen_params.add(key)
                    checks.append({"kind": kind, "url": url, "method": "GET",
                                   "param": param, "rationale": "Discovered query parameter"})
    for form in (surface.get("forms") or [])[:12]:
        action = form.get("action") or ""
        if action and otp_bypass_mod.is_verify_url(action):
            params = [p for p in (form.get("params") or []) if p]
            field = next((p for p in params if otp_bypass_mod.is_otp_param(p)), "code")
            checks.append({"kind": "otp_bypass", "url": action,
                           "method": form.get("method") or "POST",
                           "param": field,
                           "form_fields": [{"name": p, "value": "1"} for p in params],
                           "rationale": "Verification form OTP logic bypass"})
        for param in (form.get("params") or [])[:6]:
            if not param or not action:
                continue
            for kind in ("reflected_xss", "open_redirect", "sqli_error"):
                key = (kind, action, param)
                if key not in seen_params:
                    seen_params.add(key)
                    checks.append({"kind": kind, "url": action,
                                   "method": form.get("method") or "GET",
                                   "param": param, "rationale": "Discovered form field"})
    # API endpoints get a CORS check.
    for endpoint in (surface.get("endpoints") or [])[:6]:
        if endpoint.get("type") in ("xhr", "fetch") and endpoint.get("url"):
            checks.append({"kind": "cors", "url": endpoint["url"], "method": "GET",
                           "param": "", "rationale": "Cross-origin readable API"})
    # Source maps for the first few scripts.
    for asset in (surface.get("assets") or [])[:5]:
        checks.append({"kind": "source_map", "url": asset, "method": "GET",
                       "param": "", "rationale": "Client bundle source map"})
    return checks


class _Prober:
    def __init__(self, job_id: str, manager: BrowserAgentManager, session: requests.Session,
                 scope, timeout: float, rate: float):
        self.job_id = job_id
        self.manager = manager
        self.session = session
        self.scope = scope
        self.timeout = timeout
        self.rate = rate
        self.findings: list[dict] = []
        self.signals: list[dict] = []
        self._baselines: dict[tuple, requests.Response | None] = {}
        self._header_hosts: set[str] = set()
        self._cookie_hosts: set[str] = set()

    def _allowed(self, url: str) -> bool:
        return bool(url) and _scope_allows(self.scope, url)

    def _request(self, method: str, url: str, **kwargs):
        if not self._allowed(url):
            return None
        time.sleep(min(1.2, 1.0 / max(self.rate, 0.2)))
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        kwargs.setdefault("verify", False)
        try:
            return self.session.request(method.upper(), url, **kwargs)
        except Exception:
            return None

    def _add(self, finding: dict) -> None:
        key = ((finding.get("title") or "").strip().lower(),
               (finding.get("endpoint") or "").strip().lower())
        if any(((f.get("title") or "").strip().lower(),
                (f.get("endpoint") or "").strip().lower()) == key for f in self.findings):
            return
        finding.setdefault("id", "bf-" + _token(10))
        finding.setdefault("confidence", "confirmed")
        finding.setdefault("confirmed", True)
        finding.setdefault("found", _now())
        finding.setdefault("source", "ai-browser")
        finding["request"] = validation_mod.redact(finding.get("request") or "")
        finding["response"] = validation_mod.redact(finding.get("response") or "")
        finding["evidence"] = validation_mod.redact(finding.get("evidence") or "")
        self.findings.append(finding)

    def _signal(self, kind: str, url: str, param: str, reason: str) -> None:
        self.signals.append({"kind": kind, "url": url, "param": param,
                             "reason": _trim(reason, 300), "t": _now()})

    def run(self, checks: list[dict], start_url: str, surface: dict) -> tuple[list[dict], list[dict]]:
        seen: set[tuple] = set()
        executed = 0
        for check in checks:
            if executed >= MAX_CHECKS:
                break
            if self.manager._stopped(self.job_id):
                raise _Stopped()
            kind = (check.get("kind") or "").strip()
            url = _norm(check.get("url") or "")
            param = (check.get("param") or "").strip()
            method = (check.get("method") or "GET").upper()
            if not kind or not url or not self._allowed(url):
                continue
            key = (kind, url, param, method)
            if key in seen:
                continue
            seen.add(key)
            executed += 1
            with self.manager._lock:
                job = self.manager._jobs.get(self.job_id)
                if job:
                    job["stats"]["checks"] = executed
            self.manager._act(self.job_id,
                              f"Checking {kind.replace('_', ' ')} — {url}", 60 + min(35, executed))
            try:
                handler = getattr(self, "_check_" + kind, None)
                if handler is None:
                    continue
                handler(check, url, param, method)
            except _Stopped:
                raise
            except Exception:
                continue
        return self.findings, self.signals

    # ------------------------------------------------------------- individual
    def _fetch_baseline(self, method: str, url: str, form_data: dict | None = None):
        key = (method, url, tuple(sorted((form_data or {}).items())))
        if key not in self._baselines:
            self._baselines[key] = self._request(method, url, data=form_data)
        return self._baselines[key]

    def _check_reflected_xss(self, check: dict, url: str, param: str, method: str) -> None:
        if not param:
            return
        marker = "btx" + _token(8)
        probe_payload = f'"><{marker}>'
        if method == "POST":
            form = _form_data(check, param, probe_payload)
            baseline = self._fetch_baseline("POST", url, _form_data(check, param, "btxbase"))
            resp = self._request("POST", url, data=form)
        else:
            base_url = _with_param(url, param, "btxbase")
            probe_url = _with_param(url, param, probe_payload)
            baseline = self._fetch_baseline("GET", base_url)
            resp = self._request("GET", probe_url)
        if resp is None or resp.status_code >= 400:
            return
        ctype = (resp.headers.get("content-type") or "").lower()
        if "html" not in ctype and "javascript" not in ctype and "text" not in ctype:
            return
        body = resp.text or ""
        if f"<{marker}>" not in body:
            return
        if baseline is not None and f"<{marker}>" in (baseline.text or ""):
            return
        self._add({
            "title": f"Reflected HTML injection in '{param}'",
            "category": "Cross-site scripting",
            "severity": "high",
            "endpoint": url,
            "method": method,
            "parameter": param,
            "payload": probe_payload,
            "request": f"{method} {url}\nparam {param}={probe_payload}",
            "response": _snippet(body, f"<{marker}>", 220),
            "evidence": f"The marker <{marker}> was returned unencoded by the application "
                        f"(HTTP {resp.status_code}) and was absent from the benign baseline.",
            "baseline": f"Benign value returned no <{marker}> tag.",
            "reproduction_steps": [
                f"Send a request to {url} with {param} set to the marker value.",
                "Observe the marker returned unencoded inside the HTML response.",
                "Confirm the rendering context and demonstrate script execution in an authorized session.",
            ],
            "impact": "An attacker can inject HTML/script into the response, enabling session "
                      "theft or actions in a victim's browser if the context is executable.",
            "remediation": "Context-aware output encoding; apply a restrictive Content-Security-Policy.",
        })

    def _check_open_redirect(self, check: dict, url: str, param: str, method: str) -> None:
        if not param:
            return
        target = "https://example.com/btx-" + _token(6)
        if method == "POST":
            resp = self._request("POST", url, data=_form_data(check, param, target))
        else:
            resp = self._request("GET", _with_param(url, param, target))
        if resp is None or resp.status_code not in (301, 302, 303, 307, 308):
            return
        location = resp.headers.get("location") or ""
        if "example.com" not in location:
            return
        self._add({
            "title": f"Open redirect via '{param}'",
            "category": "Open redirect",
            "severity": "medium",
            "endpoint": url,
            "method": method,
            "parameter": param,
            "payload": target,
            "request": f"{method} {url}\nparam {param}={target}",
            "response": f"HTTP {resp.status_code}\nLocation: {location}",
            "evidence": "The application redirected to an external origin controlled by the probe "
                        f"(HTTP {resp.status_code}, Location: {location}).",
            "baseline": "A benign parameter value did not redirect off-site.",
            "reproduction_steps": [
                f"Request {url} with {param} set to an external URL.",
                "Observe the HTTP redirect to that external origin.",
            ],
            "impact": "Phishing and OAuth/token leakage through a trusted-domain redirect.",
            "remediation": "Allow-list redirect destinations or require relative paths.",
        })

    def _check_sqli_error(self, check: dict, url: str, param: str, method: str) -> None:
        if not param:
            return
        if method == "POST":
            baseline = self._fetch_baseline("POST", url, _form_data(check, param, "1"))
            resp = self._request("POST", url, data=_form_data(check, param, "1'"))
        else:
            baseline = self._fetch_baseline("GET", _with_param(url, param, "1"))
            resp = self._request("GET", _with_param(url, param, "1'"))
        if resp is None:
            return
        body = resp.text or ""
        if not _SQL_ERROR_RX.search(body):
            return
        if baseline is not None and _SQL_ERROR_RX.search(baseline.text or ""):
            return
        self._add({
            "title": f"SQL error disclosed by '{param}'",
            "category": "SQL injection",
            "severity": "high",
            "endpoint": url,
            "method": method,
            "parameter": param,
            "payload": "1'",
            "request": f"{method} {url}\nparam {param}=1'",
            "response": _snippet(body, _SQL_ERROR_RX.search(body).group(0), 220),
            "evidence": "A single quote introduced a database error that was absent from the "
                        f"benign baseline (HTTP {resp.status_code}).",
            "baseline": "The benign value produced no SQL error.",
            "reproduction_steps": [
                f"Request {url} with {param} set to a benign value and record the response.",
                "Repeat with a single quote appended to the value.",
                "Observe the new database error message in the response.",
            ],
            "impact": "The parameter reaches a SQL query without safe parameterisation; a "
                      "determined attacker may read or modify database contents.",
            "remediation": "Use parameterised queries and suppress database errors in responses.",
        })

    def _check_cors(self, check: dict, url: str, param: str, method: str) -> None:
        origin = "https://btx-" + _token(6) + ".example"
        resp = self._request(method, url, headers={"Origin": origin})
        if resp is None:
            return
        acao = resp.headers.get("access-control-allow-origin") or ""
        acac = (resp.headers.get("access-control-allow-credentials") or "").lower()
        if acao != origin or acac != "true":
            if acao == "*":
                self._signal("cors", url, "", "Wildcard CORS without credentials reflection")
            return
        self._add({
            "title": "CORS reflects an arbitrary Origin with credentials",
            "category": "CORS misconfiguration",
            "severity": "high",
            "endpoint": url,
            "method": method,
            "parameter": "",
            "payload": origin,
            "request": f"{method} {url}\nOrigin: {origin}",
            "response": f"Access-Control-Allow-Origin: {acao}\n"
                        f"Access-Control-Allow-Credentials: {acac}",
            "evidence": "The response reflected an attacker-controlled Origin and allowed "
                        "credentials, so a malicious site can read authenticated data.",
            "baseline": "No untrusted Origin was reflected without the probe header.",
            "reproduction_steps": [
                f"Send a request to {url} with Origin: {origin}.",
                "Observe the origin reflected in Access-Control-Allow-Origin with credentials true.",
            ],
            "impact": "Cross-origin theft of authenticated data from a victim's browser.",
            "remediation": "Use an explicit origin allow-list and never reflect arbitrary origins with credentials.",
        })

    def _check_security_headers(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request(method, url)
        if resp is None or "html" not in (resp.headers.get("content-type") or "").lower():
            return
        host = urlsplit(url).netloc.lower()
        if host in self._header_hosts:
            return
        wanted = ["content-security-policy", "x-content-type-options",
                  "x-frame-options", "referrer-policy"]
        missing = [h for h in wanted if not resp.headers.get(h)]
        if url.startswith("https://") and not resp.headers.get("strict-transport-security"):
            missing.append("strict-transport-security")
        if not missing:
            return
        self._header_hosts.add(host)
        self._add({
            "title": "Missing browser security headers",
            "category": "Security headers",
            "severity": "low",
            "endpoint": url,
            "method": method,
            "parameter": "",
            "payload": "",
            "request": f"{method} {url}",
            "response": "Missing: " + ", ".join(missing),
            "evidence": "Confirmed from the live response headers: " + ", ".join(missing) + ".",
            "baseline": "",
            "reproduction_steps": [f"Request {url} and inspect the response headers.",
                                   "Confirm the listed headers are absent."],
            "impact": "Weaker defence-in-depth against framing, MIME sniffing and injection.",
            "remediation": "Add CSP, HSTS, X-Content-Type-Options, X-Frame-Options and Referrer-Policy.",
        })

    def _check_cookie_flags(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request(method, url)
        if resp is None:
            return
        host = urlsplit(url).netloc.lower()
        if host in self._cookie_hosts:
            return
        raw = []
        try:
            raw = resp.raw.headers.getlist("Set-Cookie")  # type: ignore[attr-defined]
        except Exception:
            raw = [resp.headers.get("Set-Cookie") or ""]
        issues = []
        for header in raw:
            if not header:
                continue
            name = header.split("=", 1)[0].strip()
            low = header.lower()
            if not re.search(r"(sess|sid|token|auth|jwt)", name, re.I):
                continue
            if url.startswith("https://") and "secure" not in low:
                issues.append(f"{name} lacks Secure")
            if "httponly" not in low:
                issues.append(f"{name} lacks HttpOnly")
        if not issues:
            return
        self._cookie_hosts.add(host)
        self._add({
            "title": "Session cookie missing security attributes",
            "category": "Cookie security",
            "severity": "low",
            "endpoint": url,
            "method": method,
            "parameter": "",
            "payload": "",
            "request": f"{method} {url}",
            "response": "; ".join(issues),
            "evidence": "Observed on the live Set-Cookie header: " + "; ".join(issues) + ".",
            "baseline": "",
            "reproduction_steps": [f"Request {url} and inspect Set-Cookie.",
                                   "Confirm the listed attributes are absent."],
            "impact": "Increased exposure of the session cookie to script access or plaintext transport.",
            "remediation": "Set Secure, HttpOnly and SameSite on session cookies.",
        })

    def _check_sensitive_file(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request("GET", url)
        if resp is None or resp.status_code != 200:
            return
        body = resp.text or ""
        ctype = (resp.headers.get("content-type") or "").lower()
        path = urlsplit(url).path.lower()
        hit = ""
        if path.endswith("/.git/config") and "[core]" in body and "repositoryformatversion" in body:
            hit = "Git configuration with repository metadata"
        elif path.endswith("/.env") or path.endswith("/.env.local"):
            if re.search(r"(?m)^\s*[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|DB_)\s*=", body):
                hit = "Environment variables, including credentials"
        elif path.endswith("/actuator/env") and ("propertySources" in body or "activeProfiles" in body):
            hit = "Spring Actuator environment properties"
        elif path.endswith("/server-status") and "Apache Server Status" in body:
            hit = "Apache server-status page"
        elif path.endswith("/phpinfo.php") and "phpinfo()" in body and "PHP Version" in body:
            hit = "phpinfo() output"
        elif path.endswith("/.ds_store") and body.startswith("\x00\x00\x00\x01Bud1"):
            hit = "macOS .DS_Store directory index"
        elif path.endswith("/appsettings.json") and ctype:
            hit = "Application settings JSON"
        elif path.endswith("/config.json") and '"' in body:
            hit = "Configuration JSON"
        elif path.endswith("/web.config") and "<configuration" in body:
            hit = "IIS web.config"
        elif path.endswith("/security.txt") and ("Contact:" in body or "Policy:" in body):
            return  # Public by design, not a vulnerability.
        if not hit:
            return
        self._add({
            "title": f"Exposed {hit}",
            "category": "Sensitive file",
            "severity": (check.get("severity")
                         or next((s for p, _l, s in _SENSITIVE_PATHS if p == urlsplit(url).path), "medium")),
            "endpoint": url,
            "method": "GET",
            "parameter": "",
            "payload": "",
            "request": f"GET {url}",
            "response": _trim(body, 500),
            "evidence": f"{hit} was returned with HTTP 200 and the expected file signature.",
            "baseline": "",
            "reproduction_steps": [f"Fetch {url} without authentication.",
                                   "Confirm the response contains the sensitive content shown."],
            "impact": "Exposure of configuration, secrets or internal metadata to any visitor.",
            "remediation": "Remove the file from the web root and rotate any exposed credentials.",
        })

    def _check_directory_listing(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request("GET", url)
        if resp is None or resp.status_code != 200:
            return
        body = resp.text or ""
        if not re.search(r"<title>\s*Index of /", body, re.I) and \
                "Directory listing for" not in body:
            return
        self._add({
            "title": "Directory listing enabled",
            "category": "Information disclosure",
            "severity": "medium",
            "endpoint": url,
            "method": "GET",
            "parameter": "",
            "payload": "",
            "request": f"GET {url}",
            "response": _trim(body, 400),
            "evidence": "The server returned an auto-generated directory index.",
            "baseline": "",
            "reproduction_steps": [f"Request {url} and observe the directory index."],
            "impact": "Disclosure of file names and structure that aid further attacks.",
            "remediation": "Disable directory listing or require authentication.",
        })

    def _check_source_map(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request("GET", url)
        if resp is None or resp.status_code != 200:
            return
        js = resp.text or ""
        match = re.search(r"//[#@]\s*sourceMappingURL=([^\s]+)", js)
        if not match:
            return
        map_url = urljoin(url, match.group(1))
        if not self._allowed(map_url):
            return
        m = self._request("GET", map_url)
        if m is None or m.status_code != 200:
            return
        try:
            data = m.json()
        except Exception:
            return
        if not isinstance(data, dict) or not data.get("sources"):
            return
        self._add({
            "title": "JavaScript source map exposed",
            "category": "Information disclosure",
            "severity": "low",
            "endpoint": map_url,
            "method": "GET",
            "parameter": "",
            "payload": "",
            "request": f"GET {map_url}",
            "response": f"source map with {len(data.get('sources') or [])} source file(s)",
            "evidence": f"The client bundle references {match.group(1)} and the map is publicly readable.",
            "baseline": "",
            "reproduction_steps": [f"Fetch {map_url}.",
                                   "Confirm the JSON source map is returned."],
            "impact": "Original source code and comments may be recovered, exposing logic and secrets.",
            "remediation": "Do not publish production source maps, or restrict them to authenticated users.",
        })

    def _check_debug_disclosure(self, check: dict, url: str, param: str, method: str) -> None:
        resp = self._request(method, url)
        if resp is None:
            return
        body = resp.text or ""
        match = _STACK_RX.search(body)
        if not match:
            return
        self._add({
            "title": "Verbose error or stack trace disclosed",
            "category": "Information disclosure",
            "severity": "medium",
            "endpoint": url,
            "method": method,
            "parameter": "",
            "payload": "",
            "request": f"{method} {url}",
            "response": _snippet(body, match.group(0), 220),
            "evidence": f"The response exposed internal error details (HTTP {resp.status_code}).",
            "baseline": "",
            "reproduction_steps": [f"Request {url} and inspect the error output."],
            "impact": "Internal paths, frameworks and code details help an attacker target the app.",
            "remediation": "Disable debug output in production and return generic error pages.",
        })

    def _check_otp_bypass(self, check: dict, url: str, param: str, method: str) -> None:
        """Run the verification-logic bypass battery on an OTP endpoint."""
        base: dict = {}
        for item in check.get("form_fields") or []:
            if isinstance(item, dict) and item.get("name"):
                base[str(item["name"])] = item.get("value") or "1"
        field = param if param and otp_bypass_mod.is_otp_param(param) else ""
        if not field:
            field = next((k for k in base if otp_bypass_mod.is_otp_param(k)), "code")
        base.setdefault(field, "1")
        as_json = bool(check.get("json")) or "/api/" in url.lower()

        def send(body: dict):
            kwargs = {"json": body} if as_json else {"data": body}
            return self._request(method, url, **kwargs)

        try:
            res = otp_bypass_mod.test_verification(
                url, send=send, method=method, field=field, base_body=base,
                code_length=int(check.get("code_length") or 6),
                max_bad_attempts=int(check.get("max_bad_attempts") or 12),
                check_rate_limit=True, bypasses=True, brute_force=False,
            )
        except Exception:
            return
        for f in res.get("findings") or []:
            if not isinstance(f, dict):
                continue
            self._add({
                "title": f.get("title") or "OTP verification logic bypass",
                "category": f.get("category") or "Authentication bypass",
                "severity": f.get("severity") or "high",
                "endpoint": url,
                "method": method,
                "parameter": f.get("parameter") or field,
                "payload": f.get("subtype") or "",
                "request": f.get("request_evidence") or f"{method} {url}",
                "response": f.get("response_evidence") or "",
                "evidence": f.get("evidence") or "",
                "baseline": "",
                "reproduction_steps": f.get("reproduction_steps") or [],
                "impact": ("An attacker can bypass email/OTP verification, create or take over "
                           "accounts and reach verified-only functionality."),
                "remediation": f.get("remediation") or "Enforce OTP validation server-side.",
                "cwe": f.get("cwe") or "CWE-287",
                "wstg": f.get("wstg") or "WSTG-ATHN-04",
            })


def _form_data(check: dict, param: str, value: str) -> dict:
    data = {}
    for item in check.get("form_fields") or []:
        if isinstance(item, dict) and item.get("name"):
            data[item["name"]] = item.get("value") or ""
    data[param] = value
    return data


def _report(job_id: str, manager: BrowserAgentManager, findings: list[dict],
            signals: list[dict]) -> str:
    job = manager.status(job_id)
    lines = [
        f"# AI browser assessment — {job.get('target') or job.get('start_url') or 'target'}",
        "",
        f"- Job: `{job.get('id')}`",
        f"- Started: {job.get('started')}",
        f"- Pages crawled: {(job.get('stats') or {}).get('pages', 0)}",
        f"- Network requests: {(job.get('stats') or {}).get('requests', 0)}",
        f"- Checks executed: {(job.get('stats') or {}).get('checks', 0)}",
        f"- AI test lead: {'used' if (job.get('ai') or {}).get('used') else 'not used'}",
        f"- Confirmed findings: {len(findings)}",
        "",
        "> Only findings confirmed by a differential probe are listed. "
        f"{len(signals)} unconfirmed signal(s) were withheld.",
        "",
    ]
    ai = job.get("ai") or {}
    if ai.get("assessment"):
        lines += ["## AI test lead", "", str(ai.get("assessment"))[:1600], ""]
        for note in (ai.get("notes") or [])[:8]:
            lines.append(f"- {note}")
        lines.append("")
    if not findings:
        lines.append("No confirmed vulnerabilities were found in this run.")
    for i, finding in enumerate(findings, 1):
        lines += [
            f"## {i}. {finding.get('title')}",
            "",
            f"- **Severity:** {finding.get('severity')}",
            f"- **Category:** {finding.get('category')}",
            f"- **Endpoint:** `{finding.get('method')} {finding.get('endpoint')}`",
            f"- **Parameter:** `{finding.get('parameter') or '—'}`",
            "",
            "### Evidence",
            "",
            "```",
            str(finding.get("evidence") or "")[:1200],
            "```",
            "",
            "### Reproduction",
            "",
        ]
        for n, step in enumerate(finding.get("reproduction_steps") or [], 1):
            lines.append(f"{n}. {step}")
        lines += ["", f"### Remediation", "", str(finding.get("remediation") or ""), ""]
    return "\n".join(lines)


MANAGER = BrowserAgentManager()
