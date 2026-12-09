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
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker" / "docker-compose.yml"
CONTAINER = "reconmaster-tools"
IMAGE = "reconmaster-tools:latest"

_lock = threading.RLock()
_cache = {"checked": False, "ready": False, "status": {}}


def _sh(args, timeout=60, input_text=None):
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
# Generic exec
# --------------------------------------------------------------------------- #
def run_tool(argv: list[str], stdin: str | None = None, timeout: int = 300) -> dict:
    """Run one tool inside the container. Returns available/lines/stdout/error."""
    if not container_running():
        st = ensure_up()
        if not st["ready"]:
            return {"available": False, "error": st["reason"], "lines": []}
    cmd = ["docker", "exec", "-i", CONTAINER] + argv
    rc, out, err = _sh(cmd, timeout=timeout, input_text=stdin)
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
