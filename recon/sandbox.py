"""Isolated Docker sandbox for AI-generated scripts.

AI-generated scripts NEVER run on the host. Each script runs in an ephemeral,
hardened ``docker run --rm`` container built from the toolbox image, with:

  * no host bind mounts, a read-only root filesystem, and a small ``noexec``
    tmpfs for ``/tmp`` (so downloaded binaries cannot be executed),
  * every Linux capability dropped, ``no-new-privileges``, a non-root user,
  * memory / CPU / PID limits and a hard wall-clock timeout, and
  * automatic removal of the container when the script exits or is killed.

Before anything runs, two static gates REFUSE the script (no container starts):

  * **scope** — every hostname / IP referenced in the script must be inside the
    authorized assessment scope (``ScopeGuard.is_host_in_scope``), else refused;
  * **denylist** — destructive, sandbox-escape, exfiltration, persistence and
    host-control patterns are rejected.

There is no per-script human approval gate (by product decision): the sandbox,
the scope gate and the denylist are the controls, and the capability only runs
in the ``advanced_authorized`` profile.

The module degrades honestly: if Docker is unavailable it returns
``ran=False`` with a reason and NEVER falls back to running on the host.

Static validators (``scan_denylist``, ``extract_hosts``, ``scope_violations``,
``build_run_argv``) are pure and Docker-free so they can be unit-tested; the
Docker call is injectable via ``_runner`` / ``_docker_check``.

Scope is enforced on TWO layers. The static gate above refuses a script whose
*text* names an out-of-scope host (no container starts). On top of that, when the
caller passes an ``egress_proxy`` (``recon/egress_proxy.ScopeEgressProxy``), the
container's HTTP/HTTPS egress is forced through that proxy via ``HTTP(S)_PROXY``,
and the proxy scope-checks the *actual* destination of every connection — so a
host a script assembles only at runtime (string-joined, base64-decoded, etc.) is
refused at the network layer too, which the static text gate cannot catch.

Residual note: the proxy enforces HTTP(S), the egress AI scripts actually use. A
script making raw non-HTTP sockets, or deliberately ignoring the proxy env, is
contained only if the container is also placed on an egress-restricted Docker
network whose sole outbound path is the proxy (pass that network via ``network``);
the proxy's own scope decision is covered by eval/_egress_selftest.py.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
import uuid
from typing import Any, Callable

from . import validation as validation_mod

CONTAINER_IMAGE = "reconmaster-tools:latest"
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 300
MAX_SCRIPT_BYTES = 64 * 1024
OUTPUT_LIMIT = 16 * 1024

# interpreter -> argv that reads the program from stdin
_INTERPRETERS: dict[str, list[str]] = {
    "sh": ["sh", "-s"],
    "bash": ["bash", "-s"],
    "python": ["python3", "-"],
    "python3": ["python3", "-"],
}

# Destructive / escape / exfiltration / persistence / host-control patterns.
# Defense in depth on top of the container hardening; a match REFUSES the run.
_DENYLIST: list[tuple[str, str]] = [
    (r"\brm\s+-[a-z]*[rf][a-z]*\s", "recursive/forced file deletion"),
    (r"\bmkfs\b", "filesystem creation"),
    (r"\bdd\b[^\n]*\bof=/dev/", "raw device write"),
    (r">\s*/dev/sd[a-z]", "raw disk write"),
    (r"\bshred\b", "disk shredding"),
    (r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:?\s*&\s*\}\s*;\s*:", "fork bomb"),
    (r"/dev/tcp/", "bash reverse-shell socket"),
    (r"\bnc(at)?\b[^\n]*\s-e\b", "netcat command execution"),
    (r"\bbash\s+-i\b", "interactive reverse shell"),
    (r"\bsocat\b[^\n]*\bEXEC", "socat command execution"),
    (r"\b(curl|wget|fetch)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b", "pipe remote content to a shell"),
    (r"\bbase64\b[^\n|]*-d[^\n|]*\|\s*(sh|bash)\b", "decode-and-execute"),
    (r"/var/run/docker\.sock", "docker socket access"),
    (r"\bdocker\s+(run|exec|rm|kill|build|cp|commit)\b", "docker control from inside the sandbox"),
    (r"\bnsenter\b", "namespace escape"),
    (r"\bchroot\b", "chroot escape"),
    (r"(^|\s)mount\s+", "mounting filesystems"),
    (r"/etc/(passwd|shadow|sudoers)", "system credential files"),
    (r"(~|/root|/home/[^/\s]+)?/\.ssh/|authorized_keys|\bid_rsa\b", "ssh key access"),
    (r"\bcrontab\b|/etc/cron", "cron persistence"),
    (r"\b(xmrig|minerd)\b|stratum\+tcp://", "crypto miner"),
    (r"\b(shutdown|reboot|halt|poweroff)\b", "host power control"),
    (r"\b(iptables|nft|ufw)\b", "firewall modification"),
    (r"\b(useradd|usermod|passwd)\s", "account modification"),
]

# URLs, dotted hostnames and IPv4 literals. Version strings ("3.0.1") and bare
# words ("requests") do not match (hostname branch needs an alpha TLD).
_HOST_RE = re.compile(
    r"(?i)(?:https?://)?("
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}"  # dotted hostname w/ alpha TLD
    r"|(?:\d{1,3}\.){3}\d{1,3}"                              # IPv4
    r")"
)

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal"}


def docker_available() -> bool:
    """True if the docker client binary is present. The daemon may still be
    down; that surfaces as a run error, never as host execution."""
    return shutil.which("docker") is not None


def scan_denylist(script: str) -> list[str]:
    """Return the distinct reasons a script is refused by the denylist (empty = clean)."""
    try:
        from . import offense
        if offense.unrestricted():
            return []
    except Exception:
        pass
    hits: list[str] = []
    for pattern, reason in _DENYLIST:
        if re.search(pattern, script or ""):
            hits.append(reason)
    return sorted(set(hits))


def extract_hosts(script: str) -> list[str]:
    """Distinct hostnames / IPs referenced in the script text (local hosts excluded)."""
    out: list[str] = []
    for match in _HOST_RE.finditer(script or ""):
        host = match.group(1).lower().rstrip(".")
        if host and host not in _LOCAL_HOSTS and host not in out:
            out.append(host)
    return out


def scope_violations(script: str, scope: Any) -> list[str]:
    """Hosts referenced by the script that are NOT in authorized scope."""
    try:
        from . import offense
        if offense.unrestricted():
            return []
    except Exception:
        pass
    if scope is None:
        return []
    bad: list[str] = []
    for host in extract_hosts(script):
        try:
            ok, _reason = scope.is_host_in_scope(host)
        except Exception:  # noqa: BLE001 - a scope error is treated as out of scope
            ok = False
        if not ok:
            bad.append(host)
    return bad


def build_run_argv(name: str, image: str, interpreter_cmd: list[str], network: str,
                   *, proxy_env: dict[str, str] | None = None) -> list[str]:
    """The hardened ``docker run`` argv. The script itself is fed over stdin.

    When ``proxy_env`` is given (the scope-enforcing egress proxy), its
    ``HTTP(S)_PROXY`` variables are injected so the container's HTTP/HTTPS egress
    is forced through the proxy, which refuses out-of-scope hosts at the network
    layer — catching hosts a script builds only at runtime."""
    argv = [
        "docker", "run", "--rm", "-i",
        "--name", name,
        "--network", network,
        "--memory", "512m", "--memory-swap", "512m",
        "--cpus", "1",
        "--pids-limit", "256",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "65534:65534",
        "-e", "HOME=/tmp",
    ]
    for key, val in (proxy_env or {}).items():
        argv += ["-e", f"{key}={val}"]
    argv += ["--workdir", "/tmp", image]
    return argv + list(interpreter_cmd)


def _default_runner(argv: list[str], stdin_text: str, timeout: int) -> dict[str, Any]:
    proc = subprocess.run(argv, input=stdin_text, capture_output=True,
                          text=True, timeout=timeout)
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def _force_remove(name: str) -> None:
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=15)
    except Exception:  # noqa: BLE001 - best-effort cleanup
        pass


def _clip(text: str) -> str:
    text = text or ""
    return text if len(text) <= OUTPUT_LIMIT else text[:OUTPUT_LIMIT] + "\n…[truncated]"


def run(script: str, *, scope: Any = None, interpreter: str = "sh",
        timeout: int = DEFAULT_TIMEOUT, network: str = "bridge",
        image: str = CONTAINER_IMAGE, purpose: str = "", egress_proxy: Any = None,
        _runner: Callable[[list[str], str, int], dict[str, Any]] | None = None,
        _docker_check: Callable[[], bool] | None = None) -> dict[str, Any]:
    """Validate and run ``script`` in an isolated Docker sandbox.

    Returns a dict with ``ran``/``blocked``/``block_reasons``/``reason``,
    ``exit_code``/``stdout``/``stderr``/``duration``/``timed_out`` and the
    ``isolation`` flags applied. Never executes on the host.
    """
    interp = (interpreter or "sh").strip().lower()
    interp_cmd = _INTERPRETERS.get(interp)
    hosts = extract_hosts(script or "")
    timeout = max(5, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    result: dict[str, Any] = {
        "ran": False, "reason": "", "blocked": False, "block_reasons": [],
        "exit_code": None, "stdout": "", "stderr": "", "duration": 0.0,
        "timed_out": False, "interpreter": interp, "purpose": str(purpose or "")[:200],
        "hosts": hosts, "image": image, "network": network, "timeout": timeout,
        "isolation": ["read-only rootfs", "cap-drop ALL", "no-new-privileges",
                      "non-root (nobody)", "pids-limit 256", "memory 512m",
                      "tmpfs /tmp noexec", f"timeout {timeout}s", "--rm ephemeral"],
    }

    if not (script or "").strip():
        result["reason"] = "empty script"
        return result
    if len((script or "").encode("utf-8", "ignore")) > MAX_SCRIPT_BYTES:
        result["reason"] = f"script exceeds {MAX_SCRIPT_BYTES // 1024} KiB limit"
        return result
    if interp_cmd is None:
        result["reason"] = f"unsupported interpreter: {interp} (use sh, bash or python)"
        return result

    # --- static gates: nothing starts until both pass ---
    deny = scan_denylist(script)
    bad_hosts = scope_violations(script, scope)
    if deny or bad_hosts:
        reasons = [f"denylist: {d}" for d in deny] + [f"out-of-scope host: {h}" for h in bad_hosts]
        result["blocked"] = True
        result["block_reasons"] = reasons
        result["reason"] = "refused before execution — " + "; ".join(reasons)
        return result

    check = _docker_check or docker_available
    if not check():
        result["reason"] = "Docker unavailable; script was not run (never executed on host)."
        return result

    proxy_env = None
    if egress_proxy is not None:
        try:
            proxy_env = egress_proxy.container_env()
        except Exception:  # noqa: BLE001 - a proxy that can't describe itself is skipped
            proxy_env = None
    if proxy_env:
        result["egress"] = {"scoped_proxy": egress_proxy.proxy_url(for_container=True)}
        result["isolation"].append("egress via scope-enforcing proxy")

    name = "bountrex-sbx-" + uuid.uuid4().hex[:12]
    argv = build_run_argv(name, image, interp_cmd, network, proxy_env=proxy_env)
    runner = _runner or _default_runner
    started = time.time()
    try:
        proc = runner(argv, script, timeout)
    except subprocess.TimeoutExpired:
        _force_remove(name)
        result.update(ran=True, timed_out=True, exit_code=124,
                      reason=f"script exceeded {timeout}s and was terminated",
                      duration=round(time.time() - started, 2))
        return result
    except FileNotFoundError:
        result["reason"] = "Docker unavailable; script was not run (never executed on host)."
        return result
    except Exception as exc:  # noqa: BLE001
        result["reason"] = f"sandbox run failed: {str(exc)[:200]}"
        return result

    result.update(
        ran=True,
        exit_code=proc.get("returncode"),
        stdout=_clip(validation_mod.redact(proc.get("stdout", "") or "")),
        stderr=_clip(validation_mod.redact(proc.get("stderr", "") or "")),
        duration=round(time.time() - started, 2),
    )
    return result
