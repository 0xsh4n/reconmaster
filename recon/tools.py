"""Docker tool orchestration.

External CLIs (subfinder, dnsx, httpx, katana, nuclei, gau, dalfox,
interactsh-client, subcracker, shodan, censys) run inside the `reconmaster-tools`
container so the host only needs Docker. This module detects Docker, brings the
toolbox up, and shells into it (`docker exec`).

Everything degrades gracefully: if Docker isn't installed, the image isn't built,
or a tool fails, the wrapper returns ``{"available": False, ...}`` and the engine
logs it and moves on — the app never breaks because Docker is absent.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from .utils import DEFAULT_UA

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker" / "docker-compose.yml"
CONTAINER = "reconmaster-tools"
IMAGE = "reconmaster-tools:latest"

_lock = threading.RLock()
_cache = {"checked": False, "ready": False, "status": {}}


# --------------------------------------------------------------------------- #
# Live command-execution visibility (PROMPT 01)
#
# Each external tool invocation is recorded — the exact command, a live status
# (running / done / error / cancelled), streaming stdout, duration and exit code
# — so the UI can show what is running right now and persist it with the scan.
# A per-thread context carries the active recorder + cancel flag into run_tool
# without threading them through every tool wrapper.
# --------------------------------------------------------------------------- #
_ctx = threading.local()
_STREAM_CAP = 6000  # max chars of stdout/stderr kept per run


def _now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _tail(text: str, cap: int = _STREAM_CAP) -> str:
    text = text or ""
    if len(text) <= cap:
        return text
    return "…(truncated)…\n" + text[-cap:]


class ToolRunRecorder:
    """Thread-safe log of external command executions for one scan."""

    def __init__(self, max_runs: int = 200):
        self._runs: list[dict] = []
        self._lock = threading.RLock()
        self.max_runs = max_runs

    def start(self, tool: str, argv) -> dict:
        with self._lock:
            rec = {
                "id": len(self._runs) + 1, "tool": tool,
                "cmd": " ".join(str(a) for a in argv),
                "status": "running", "started": _now_hms(), "finished": None,
                "duration": None, "rc": None, "stdout": "", "stderr": "",
                "lines": 0, "cancelled": False, "_t0": time.time(),
            }
            self._runs.append(rec)
            if len(self._runs) > self.max_runs:
                del self._runs[0]
            return rec

    def live_stdout(self, rec: dict, text: str) -> None:
        with self._lock:
            rec["stdout"] = _tail(text)

    def finish(self, rec: dict, rc, out: str, err: str, cancelled: bool = False) -> None:
        with self._lock:
            rec["rc"] = rc
            rec["duration"] = round(time.time() - rec.get("_t0", time.time()), 2)
            rec["finished"] = _now_hms()
            rec["lines"] = len([ln for ln in (out or "").splitlines() if ln.strip()])
            rec["stdout"] = _tail(out)
            rec["stderr"] = _tail(err)
            rec["cancelled"] = cancelled
            rec["status"] = "cancelled" if cancelled else ("done" if rc == 0 else "error")

    def export(self) -> list[dict]:
        with self._lock:
            return [{k: v for k, v in r.items() if not k.startswith("_")} for r in self._runs]


def set_context(recorder: ToolRunRecorder | None = None, cancel=None) -> None:
    _ctx.recorder = recorder
    _ctx.cancel = cancel


def clear_context() -> None:
    _ctx.recorder = None
    _ctx.cancel = None


def _recorder() -> ToolRunRecorder | None:
    return getattr(_ctx, "recorder", None)


def _ctx_cancel():
    return getattr(_ctx, "cancel", None)


def _kill(p) -> None:
    try:
        p.kill()
    except Exception:  # noqa: BLE001
        pass
    if os.name == "nt":  # docker exec spawns a child; kill the whole tree
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)],
                           capture_output=True, timeout=10)
        except Exception:  # noqa: BLE001
            pass


def _sh(args, timeout=60, input_text=None, cancel=None, on_output=None):
    # Fast path for management/one-shot calls that need neither cancellation nor
    # live streaming — keeps the original behaviour exactly.
    if cancel is None and on_output is None:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                               encoding="utf-8", errors="replace", input=input_text)
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", "executable not found"
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except Exception as exc:  # noqa: BLE001
            return 1, "", str(exc)

    # Streaming/cancellable path — read stdout + stderr on reader threads so the
    # UI sees output as it arrives and a stop kills the process promptly.
    try:
        p = subprocess.Popen(
            args, stdin=subprocess.PIPE if input_text is not None else None,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1)
    except FileNotFoundError:
        return 127, "", "executable not found"
    except Exception as exc:  # noqa: BLE001
        return 1, "", str(exc)

    out_buf: list[str] = []
    err_buf: list[str] = []

    def _reader(stream, buf):
        try:
            for line in stream:
                buf.append(line)
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                stream.close()
            except Exception:  # noqa: BLE001
                pass

    if input_text is not None:
        try:
            p.stdin.write(input_text)
            p.stdin.close()
        except Exception:  # noqa: BLE001
            pass
    to = threading.Thread(target=_reader, args=(p.stdout, out_buf), daemon=True)
    te = threading.Thread(target=_reader, args=(p.stderr, err_buf), daemon=True)
    to.start(); te.start()

    deadline = time.time() + timeout
    verdict = None
    while True:
        rc = p.poll()
        if on_output:
            on_output("".join(out_buf[:]))
        if rc is not None:
            break
        if cancel and cancel():
            _kill(p); verdict = "cancelled"; break
        if time.time() > deadline:
            _kill(p); verdict = "timeout"; break
        time.sleep(0.2)
    to.join(3); te.join(3)
    out = "".join(out_buf)
    err = "".join(err_buf)
    if on_output:
        on_output(out)
    if verdict == "cancelled":
        return 130, out, "cancelled"
    if verdict == "timeout":
        return 124, out, (err or "timeout")
    return p.returncode, out, err


def _docker_bin() -> str | None:
    return shutil.which("docker")


def docker_available() -> bool:
    if not _docker_bin():
        return False
    rc, _, _ = _sh(["docker", "version", "--format", "{{.Server.Version}}"], timeout=15)
    return rc == 0


def image_exists() -> bool:
    rc, _, _ = _sh(["docker", "image", "inspect", IMAGE], timeout=15)
    return rc == 0


def container_running() -> bool:
    if os.environ.get("RECON_DISABLE_DOCKER_TOOLS", "").strip().lower() in {"1", "true", "yes"}:
        return False
    rc, out, _ = _sh(["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER], timeout=15)
    return rc == 0 and out.strip() == "true"


def ensure_up(build: bool = False) -> dict:
    """Best-effort: make the toolbox container running. Never raises."""
    with _lock:
        if not docker_available():
            st = {"ready": False, "reason": "Docker is not installed/running on the host."}
            _cache.update(checked=True, ready=False, status=st)
            return st
        if container_running():
            st = {"ready": True, "reason": "toolbox running"}
            _cache.update(checked=True, ready=True, status=st)
            return st
        if not image_exists() and not build:
            st = {"ready": False,
                  "reason": "toolbox image not built. Run: docker compose -f docker/docker-compose.yml build"}
            _cache.update(checked=True, ready=False, status=st)
            return st
        args = ["docker", "compose", "-f", str(COMPOSE), "up", "-d"]
        if build:
            args.insert(4, "--build")
        rc, out, err = _sh(args, timeout=1800 if build else 120)
        ok = rc == 0 and container_running()
        st = {"ready": ok, "reason": "started" if ok else (err or out or "compose up failed").strip()[:300]}
        _cache.update(checked=True, ready=ok, status=st)
        return st


def status() -> dict:
    return {
        "docker": docker_available(),
        "image": image_exists() if _docker_bin() else False,
        "container": container_running() if _docker_bin() else False,
        "compose_file": str(COMPOSE),
        "last": _cache.get("status", {}),
    }


# --------------------------------------------------------------------------- #
# Tool registry health-check (PROMPT 08)
# --------------------------------------------------------------------------- #
_VER_RE = re.compile(r"v?\d+\.\d+(?:\.\d+)?")


def _parse_version(text: str) -> str | None:
    m = _VER_RE.search(text or "")
    return m.group(0) if m else None


def _probe_tool(check: list[str], timeout: int = 8) -> dict:
    """Run one tool's check command in the container; classify the outcome.

    status is one of: installed | missing | error. These probes are deliberately
    NOT recorded by the ToolRunRecorder (they aren't part of a scan) and use the
    plain fast path of _sh.
    """
    rc, out, err = _sh(["docker", "exec", CONTAINER] + list(check), timeout=timeout)
    text = "\n".join(x for x in (out, err) if x)
    if rc == 0:
        return {"status": "installed", "version": _parse_version(text), "detail": ""}
    if re.search(r"not found|no such file|executable file|command not found", text, re.I):
        return {"status": "missing", "version": None, "detail": "not installed"}
    return {"status": "error", "version": _parse_version(text),
            "detail": (text.strip().splitlines()[0][:160] if text.strip() else f"exit {rc}")}


def health(timeout_each: int = 8) -> dict:
    """Health-check every registered tool inside the toolbox container.

    When the container isn't running every tool is reported "unknown" (nothing is
    probed) — the UI tells the user to start the toolbox first. Never raises.
    """
    from . import toolregistry as reg

    running = container_running() if _docker_bin() else False
    tools: list[dict] = []
    counts = {"installed": 0, "missing": 0, "error": 0, "unknown": 0, "total": len(reg.TOOLS)}
    for t in reg.TOOLS:
        row = {"name": t["name"], "category": t["category"], "purpose": t["purpose"],
               "install": t["install"], "docs": t.get("docs", "")}
        if not running:
            row.update(status="unknown", version=None, detail="toolbox not running")
            counts["unknown"] += 1
        else:
            try:
                res = _probe_tool(t["check"], timeout=timeout_each)
            except Exception as e:  # never let a probe break the whole report
                res = {"status": "error", "version": None, "detail": str(e)[:160]}
            row.update(res)
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        tools.append(row)
    return {"ready": running, "container": running, "tools": tools, "counts": counts}


# --------------------------------------------------------------------------- #
# Generic exec
# --------------------------------------------------------------------------- #
def run_tool(argv: list[str], stdin: str | None = None, timeout: int = 300) -> dict:
    """Run one tool inside the container. Returns available/lines/stdout/error.

    Registers the invocation with the active :class:`ToolRunRecorder` (if any) so
    the command, live stdout, status, duration and exit code are visible in the
    UI, and honours the active cancel flag — a stop kills the running process.
    """
    if not container_running():
        st = ensure_up()
        if not st["ready"]:
            return {"available": False, "error": st["reason"], "lines": []}
    cmd = ["docker", "exec", "-i", CONTAINER] + argv
    rec = _recorder()
    cancel = _ctx_cancel()
    entry = rec.start(argv[0] if argv else "tool", argv) if rec else None
    on_output = (lambda text: rec.live_stdout(entry, text)) if (rec and entry) else None
    rc, out, err = _sh(cmd, timeout=timeout, input_text=stdin,
                       cancel=cancel, on_output=on_output)
    if rec and entry:
        rec.finish(entry, rc, out, err, cancelled=bool(cancel and cancel()))
    lines = [ln for ln in (out or "").splitlines() if ln.strip()]
    return {"available": True, "rc": rc, "lines": lines,
            "stdout": out, "error": (err.strip()[:300] if rc != 0 else None)}


def _jsonl(lines: list[str]) -> list[dict]:
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except Exception:
            continue
    return out


# --------------------------------------------------------------------------- #
# Tool wrappers (each returns a tidy dict; all degrade gracefully)
# --------------------------------------------------------------------------- #
def subfinder(domain: str, timeout: int = 180, rate_limit: int = 2) -> dict:
    # The default source set is quicker and less likely to exhaust provider
    # quotas than -all. Users can still add provider keys to Subfinder config.
    r = run_tool(["subfinder", "-silent", "-duc", "-rl", str(max(1, rate_limit)),
                  "-d", domain], timeout=timeout)
    r["subdomains"] = sorted(set(r.get("lines", [])))
    return r


def dnsx(hosts: list[str], timeout: int = 180) -> dict:
    r = run_tool(["dnsx", "-silent", "-a", "-resp", "-json"], stdin="\n".join(hosts), timeout=timeout)
    r["records"] = _jsonl(r.get("lines", []))
    return r


def httpx(urls: list[str], timeout: int = 240, rate_limit: int = 2) -> dict:
    r = run_tool(["httpx", "-silent", "-json", "-title", "-tech-detect",
                  "-status-code", "-no-color", "-rate-limit", str(max(1, rate_limit)),
                  "-threads", str(max(1, min(10, rate_limit)))],
                 stdin="\n".join(urls), timeout=timeout)
    r["live"] = _jsonl(r.get("lines", []))
    return r


def _looks_api(u: str) -> bool:
    path = u.lower().split("?", 1)[0]
    return ("/api/" in path or "/graphql" in path or "/v1/" in path
            or "/v2/" in path or "/rest/" in path or path.endswith(".json"))


def katana(url: str, depth: int = 2, timeout: int = 240,
           rate_limit: int = 2) -> dict:
    """Crawl a URL and extract endpoints, including those embedded in JS.

    ``-jc`` crawls linked JS files and ``-jsl`` statically parses JavaScript for
    endpoints (the previous command had neither JS parsing nor known-file
    crawling, so API routes hidden in bundles were missed). Falls back to the
    minimal flag set when the installed katana is too old to know a flag.
    """
    rate_limit = max(1, rate_limit)
    common = ["-d", str(depth), "-u", url, "-rl", str(rate_limit),
              "-hrl", str(rate_limit), "-c", str(min(10, rate_limit))]
    r = run_tool(["katana", "-silent", "-jc", "-jsl", "-kf", "all"] + common,
                 timeout=timeout)
    # Older katana builds reject -jsl/-kf; retry with the basic crawl so we still
    # get URLs rather than nothing.
    if r.get("available") and r.get("rc") not in (0, None) and not r.get("lines"):
        err = (r.get("error") or "").lower()
        if "flag" in err or "unknown" in err or "provided but not defined" in err:
            r = run_tool(["katana", "-silent", "-jc"] + common, timeout=timeout)
            r["degraded"] = True
    urls = sorted(set(r.get("lines", [])))
    r["urls"] = urls
    r["js_files"] = [u for u in urls if u.lower().split("?", 1)[0].endswith(".js")]
    r["js_endpoints"] = [u for u in urls if _looks_api(u)]
    return r


def ffuf_paths(url: str, *, rate_limit: int = 2, timeout: int = 90) -> dict:
    """Bounded common-path discovery; tool output is discovery data, not a finding."""
    base = url.rstrip("/")
    wordlist = "\n".join((
        "admin", "api", "api/v1", "api/v2", "graphql", "swagger", "openapi.json",
        "robots.txt", "sitemap.xml", ".well-known/security.txt", "login", "health",
        "metrics", "debug", "backup", "uploads", "assets", "static", "config",
    )) + "\n"
    r = run_tool(["ffuf", "-u", base + "/FUZZ", "-w", "-:FUZZ", "-mc", "all",
                  "-fc", "404", "-rate", str(max(1, min(10, rate_limit))),
                  "-maxtime", str(min(90, max(15, timeout))), "-s"],
                 stdin=wordlist, timeout=timeout)
    hits = []
    for line in r.get("lines", []):
        value = str(line).split(" [Status:", 1)[0].strip()
        if value.startswith(("http://", "https://")):
            hits.append(value)
    r["urls"] = sorted(set(hits))
    return r


def arjun_params(url: str, *, rate_limit: int = 1, timeout: int = 120) -> dict:
    """Discover parameter names on one scoped endpoint with a slow stable profile."""
    r = run_tool(["arjun", "-u", url, "--stable", "--disable-redirects",
                  "-T", str(max(3, min(15, timeout))), "-oJ", "/dev/stdout"], timeout=timeout)
    r["parameter_output"] = "\n".join(r.get("lines", []))[:12000]
    return r


def curl_request(url: str, *, timeout: int = 15, through_proxy: bool = False) -> dict:
    """Capture one exact HTTP exchange through curl for worker/reproduction evidence."""
    args = ["curl", "--silent", "--show-error", "--include", "--max-redirs", "0",
            "--max-time", str(max(3, min(30, timeout))), "--user-agent", DEFAULT_UA]
    if through_proxy:
        args.extend(["--proxy", "http://127.0.0.1:8080"])
    args.append(url)
    return run_tool(args, timeout=timeout + 5)


def gau(domain: str, timeout: int = 180, rate_limit: int = 2) -> dict:
    r = run_tool(["gau", "--subs", "--threads", str(max(1, min(5, rate_limit))),
                  "--retries", "1", domain], timeout=timeout)
    r["urls"] = sorted(set(r.get("lines", [])))
    return r


def nuclei(target: str, severity: str = "low,medium,high,critical", timeout: int = 600) -> dict:
    r = run_tool(["nuclei", "-silent", "-jsonl", "-severity", severity, "-u", target],
                 timeout=timeout)
    r["findings"] = _jsonl(r.get("lines", []))
    return r


def dalfox(url: str, timeout: int = 300) -> dict:
    r = run_tool(["dalfox", "url", url, "--silence", "--format", "json"], timeout=timeout)
    r["results"] = _jsonl(r.get("lines", []))
    return r


def dalfox_pipe(urls: list[str], timeout: int = 600) -> dict:
    """Scan many candidate URLs for XSS at once (reads targets from stdin)."""
    if not urls:
        return {"available": True, "results": [], "lines": []}
    r = run_tool(["dalfox", "pipe", "--silence", "--no-color", "--format", "json",
                  "--skip-mining-all", "--worker", "20"],
                 stdin="\n".join(urls), timeout=timeout)
    r["results"] = _jsonl(r.get("lines", []))
    return r


def subcracker(domain: str, timeout: int = 600) -> dict:
    # 0xsh4n/subcracker — passive recon mode.
    r = run_tool(["python3", "/opt/subcracker/subcracker.py", "-u", domain,
                  "--passive", "--mode", "recon", "-o", "/work/subcracker_out"],
                 timeout=timeout)
    return r


def shodan_host(ip: str, timeout: int = 60) -> dict:
    return run_tool(["shodan", "host", ip], timeout=timeout)


# --------------------------------------------------------------------------- #
# interactsh — out-of-band (OOB) interaction server, run as a persistent
# background process inside the container so we can register a payload domain,
# fire test requests at it, then poll for interactions and correlate them.
# --------------------------------------------------------------------------- #
_OOB_EVENTS = "/work/oob_events.jsonl"
_OOB_START = "/work/oob_start.log"
_OOB_PID = "/work/oob.pid"
_OOB_DOMAIN_RE = re.compile(
    r"\b([a-z0-9]+\.(?:oast\.(?:pro|fun|live|site|online|me)|interact\.sh))\b", re.I)


def interactsh_start(wait: int = 18) -> dict:
    """Start interactsh-client detached and return its payload domain."""
    if not container_running():
        st = ensure_up()
        if not st["ready"]:
            return {"available": False, "error": st["reason"]}
    # fresh run: clear old artefacts, then launch detached
    _sh(["docker", "exec", CONTAINER, "sh", "-c",
         f"rm -f {_OOB_EVENTS} {_OOB_START} {_OOB_PID}"], timeout=15)
    _sh(["docker", "exec", "-d", CONTAINER, "sh", "-c",
         f"interactsh-client -json -o {_OOB_EVENTS} > {_OOB_START} 2>&1 & echo $! > {_OOB_PID}"],
        timeout=20)
    # poll the startup log for the payload domain
    deadline = time.time() + max(5, wait)
    while time.time() < deadline:
        rc, out, _ = _sh(["docker", "exec", CONTAINER, "sh", "-c",
                          f"cat {_OOB_START} 2>/dev/null || true"], timeout=15)
        m = _OOB_DOMAIN_RE.search(out or "")
        if m:
            return {"available": True, "payload_domain": m.group(1)}
        time.sleep(1.5)
    return {"available": False, "error": "interactsh did not report a payload domain in time"}


def interactsh_results() -> dict:
    """Read the interactions interactsh has recorded so far."""
    if not container_running():
        return {"available": False, "events": []}
    rc, out, _ = _sh(["docker", "exec", CONTAINER, "sh", "-c",
                      f"cat {_OOB_EVENTS} 2>/dev/null || true"], timeout=20)
    return {"available": True, "events": _jsonl([l for l in (out or "").splitlines() if l.strip()])}


def interactsh_stop() -> dict:
    """Stop the background interactsh-client process."""
    if not container_running():
        return {"available": False}
    _sh(["docker", "exec", CONTAINER, "sh", "-c",
         f"kill $(cat {_OOB_PID} 2>/dev/null) 2>/dev/null || pkill interactsh-client || true"],
        timeout=15)
    return {"available": True}
