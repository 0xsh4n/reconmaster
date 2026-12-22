"""Phase 6 — queue-backed launch service for the Flask app.

The ``/api/autonomous/start`` route used to build a coordinator and spawn a bare
daemon thread (``_launch_engine``): nothing durable, invisible to other workers,
lost on a crash. This service routes launches through :mod:`recon.jobqueue`
instead, while keeping the live coordinator IN the Flask process so the existing
status / pause / approve / control endpoints keep reading ``state["auto_engine"]``
exactly as before.

Design points that keep it safe:

  * **No secrets in the queue.** :func:`make_launch_spec` stores only a
    secret-free description of the launch; the AI key is re-resolved from app
    settings when the coordinator is (re)built, never persisted to the DB.
  * **Single build path.** Both the first run and a post-restart resume build the
    coordinator through the one injected ``build_fn``, so the path cannot rot
    silently — every launch exercises it.
  * **Live registry preserved.** :func:`build_run_fn` registers the coordinator in
    the app's shared ``state`` (and a cancel ``Event``) before running it, the
    same handshake ``_launch_engine`` used, so no status endpoint changes.

The spec builder and the run-fn glue are pure of Flask and take injected
collaborators, so they are unit-tested with fakes (no model, Docker, or server).
"""

from __future__ import annotations

import threading
from typing import Any, Callable

from . import jobqueue

# Keys that must never be written into a queued job's spec.
_SECRET_KEYS = ("ai_key", "api_key", "key", "token", "secret", "password")


def _strip_secrets(obj: Any) -> Any:
    """Recursively drop obvious secret-bearing keys from a spec fragment."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(s in kl for s in _SECRET_KEYS):
                continue
            out[k] = _strip_secrets(v)
        return out
    if isinstance(obj, list):
        return [_strip_secrets(v) for v in obj]
    return obj


def make_launch_spec(*, project_id: int | None, scan_id: int | None,
                     target_str: str, profile: str, allow_private: bool,
                     program_scope: dict | None, engine_options_base: dict,
                     ai_request: dict, control_seeds: dict) -> dict:
    """Assemble a durable, SECRET-FREE launch spec for a queued assessment.

    ``ai_request`` is the subset of the request used to re-resolve the model at
    build time (provider/model/base_url/role selectors) — any key-bearing field
    is stripped so no credential is ever written to the database.
    """
    spec = {
        "project_id": project_id,
        "scan_id": scan_id,
        "target_str": target_str,
        "profile": profile,
        "allow_private": bool(allow_private),
        "program_scope": program_scope,
        "engine_options_base": _strip_secrets(dict(engine_options_base or {})),
        "ai_request": _strip_secrets(dict(ai_request or {})),
        "control_seeds": {
            "disabled_caps": list((control_seeds or {}).get("disabled_caps") or []),
            "skip_phases": list((control_seeds or {}).get("skip_phases") or []),
        },
    }
    return _strip_secrets(spec)


def spec_has_secrets(spec: dict) -> bool:
    """True if any secret-bearing key survived in the spec (used by tests/guards)."""
    found = {"hit": False}

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if any(s in str(k).lower() for s in _SECRET_KEYS):
                    found["hit"] = True
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(spec)
    return found["hit"]


def register_engine(state: dict, lock, eng, cancel: threading.Event) -> None:
    """Publish the live coordinator into the app's shared state (the handshake the
    status/pause/approve/stop endpoints rely on)."""
    with lock:
        state["auto_engine"] = eng
        state["auto_cancel"] = cancel
        state["engine"] = eng
        state["cancel"] = cancel
        state["batch_running"] = True


def build_run_fn(state: dict, lock, build_fn: Callable[[dict], Any]) -> Callable[[dict], tuple]:
    """Make a worker ``run_fn(job)`` that builds, registers, and runs a coordinator.

    ``build_fn(job)`` returns ``(coordinator, cancel_event)`` — from an in-memory
    handoff on the first run (reusing the cancel the route already published, so a
    Stop pressed before the worker starts is honoured), or a freshly rebuilt
    coordinator on resume. Returns None/falsey to signal the job cannot be built.
    The coordinator runs synchronously in the worker's own thread, so the queue
    lease is renewed by the worker's heartbeat while the assessment runs.
    """
    def run_fn(job: dict) -> tuple:
        built = build_fn(job)
        if not built:
            return "failed", "assessment could not be rebuilt for this job"
        eng, cancel = built
        if cancel is None:
            cancel = threading.Event()
        register_engine(state, lock, eng, cancel)
        try:
            eng.run(cancel=cancel.is_set)
            return ("canceled" if cancel.is_set() else "done"), ""
        finally:
            with lock:
                state["batch_running"] = False
    return run_fn


def active_job_count() -> int:
    """Jobs not yet finished — used by the start route's single-run guard."""
    s = jobqueue.stats()
    return int(s.get("queued", 0)) + int(s.get("running", 0))


def reclaim_on_start(now_fn=None) -> int:
    """Startup housekeeping: return any lease-expired jobs to the queue so a
    worker can resume them. Returns the number reclaimed."""
    jobqueue.init_queue()
    if now_fn is None:
        return jobqueue.reclaim_stale()
    return jobqueue.reclaim_stale(now_fn=now_fn)


__all__ = ["make_launch_spec", "spec_has_secrets", "register_engine",
           "build_run_fn", "active_job_count", "reclaim_on_start"]
