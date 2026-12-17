"""Bring the Phase 0 docker-compose lab up/down and wait for HTTP readiness.

Stdlib + the `docker` CLI only. Readiness is decided by polling each target's
HTTP port (not by compose healthchecks), because the five images ship different
shell tooling; any HTTP response (even 401/403/404) proves the server is up.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
COMPOSE_FILE = HERE / "docker-compose.yml"
REGISTRY = HERE / "targets.json"


def load_targets() -> list[dict[str, Any]]:
    data = json.loads(REGISTRY.read_text(encoding="utf-8"))
    return data.get("targets", [])


def docker_available() -> bool:
    try:
        subprocess.run(["docker", "version"], capture_output=True, timeout=15)
        return True
    except Exception:  # noqa: BLE001
        return False


def _compose(*args: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), *args],
        capture_output=True, text=True, timeout=timeout,
    )


def up(services: list[str] | None = None) -> subprocess.CompletedProcess:
    """`docker compose up -d` (optionally a subset of services). Pulls as needed."""
    return _compose("up", "-d", *(services or []), timeout=1800)


def down(volumes: bool = False) -> subprocess.CompletedProcess:
    args = ["down"] + (["-v"] if volumes else [])
    return _compose(*args, timeout=300)


def config_ok() -> tuple[bool, str]:
    """Validate the compose file without pulling or starting anything."""
    proc = _compose("config", timeout=60)
    return proc.returncode == 0, (proc.stderr or proc.stdout)


def wait_ready(target: dict[str, Any], *, poll: float = 3.0,
               log=lambda m: None) -> bool:
    """Poll ``base_url + ready_path`` until any HTTP response, or timeout."""
    url = target["base_url"].rstrip("/") + target.get("ready_path", "/")
    deadline = time.monotonic() + int(target.get("ready_timeout", 120))
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        try:
            req = urllib.request.Request(url, method="GET",
                                         headers={"User-Agent": "reconmaster-eval/0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                log(f"  {target['name']}: ready (HTTP {resp.status}) after {attempt} probe(s)")
                return True
        except urllib.error.HTTPError as exc:
            # 401/403/404/500 all mean the server is up and answering.
            log(f"  {target['name']}: ready (HTTP {exc.code}) after {attempt} probe(s)")
            return True
        except Exception:  # noqa: BLE001 - connection refused / DNS / reset => not up yet
            time.sleep(poll)
    log(f"  {target['name']}: NOT ready after {target.get('ready_timeout', 120)}s ({url})")
    return False
