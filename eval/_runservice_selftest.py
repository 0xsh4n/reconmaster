"""Self-test for recon.run_service — the queue->coordinator launch bridge.

Covers the Flask-free glue that wires the durable queue into the app:
  * make_launch_spec never persists a secret (keys / passwords stripped);
  * build_run_fn registers the live coordinator in the app's shared ``state``
    (so status/pause/approve keep working), runs it, and clears batch_running;
  * the cancel the route published is honoured (not replaced by the worker);
  * a resume rebuilds the coordinator from the spec when the handoff is gone;
  * a build miss and a raising run both leave the job in a clean terminal state
    with batch_running cleared.

No Flask, model, Docker or server: fakes stand in for the coordinator, driven
through the real jobqueue + worker on a throwaway SQLite DB.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

_TMP = Path(tempfile.mkdtemp(prefix="btx-runsvc-"))
os.environ["RECONMASTER_DB"] = str(_TMP / "rs.db")

from recon import jobqueue, run_service, store, worker  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def _fresh_db(name: str) -> None:
    store.DB_PATH = _TMP / name
    os.environ["RECONMASTER_DB"] = str(store.DB_PATH)
    store.init_db()
    jobqueue.init_queue()


class FakeEngine:
    """Stand-in coordinator: records that it ran and what it saw in state."""

    def __init__(self, assessment_id="a-fake", on_run=None):
        self.assessment_id = assessment_id
        self.ran = False
        self.cancel_was_set_at_run = None
        self._on_run = on_run

    def run(self, cancel=lambda: False):
        self.ran = True
        self.cancel_was_set_at_run = bool(cancel())
        if self._on_run is not None:
            self._on_run(self)


def _run_one(run_fn, worker_id="w-test"):
    """Drive exactly one queued job through the real worker cycle."""
    return worker.process_one(worker_id, run_fn, reclaim=False)


# --------------------------------------------------------------- A. spec safety
_fresh_db("spec.db")

spec = run_service.make_launch_spec(
    project_id=7, scan_id=42, target_str="https://ex.test", profile="active_controlled",
    allow_private=False, program_scope={"name": "p", "in_scope": [{"asset": "ex.test"}]},
    engine_options_base={
        "excluded_assets": ["x.test"], "rate_limit": 3, "timeout": 8.0,
        # secret-bearing fields that must be stripped:
        "api_token": "SHOULD-VANISH", "db_password": "SHOULD-VANISH",
    },
    ai_request={"ai_provider": "deepseek", "ai_model": "deepseek-v4-pro",
                "ai_key": "SHOULD-VANISH", "planner_api_key": "SHOULD-VANISH"},
    control_seeds={"disabled_caps": ["nmap"], "skip_phases": ["recon"]},
)
check(run_service.spec_has_secrets(spec) is False, "spec must be secret-free")
blob = str(spec)
check("SHOULD-VANISH" not in blob, "no secret value may survive in the spec")
check("api_token" not in spec["engine_options_base"], "api_token stripped")
check("db_password" not in spec["engine_options_base"], "db_password stripped")
check("ai_key" not in spec["ai_request"], "ai_key stripped")
check("planner_api_key" not in spec["ai_request"], "per-role key stripped")
check(spec["ai_request"].get("ai_provider") == "deepseek", "non-secret ai field kept")
check(spec["engine_options_base"].get("rate_limit") == 3, "non-secret option kept")
check(spec["target_str"] == "https://ex.test" and spec["scan_id"] == 42, "core fields kept")
check(spec["control_seeds"]["disabled_caps"] == ["nmap"], "control seeds kept")


# ------------------------------------------------- B. happy path: register+run
_fresh_db("run.db")
state: dict = {}
lock = threading.RLock()

seen = {"batch_running_during_run": None, "engine_during_run": None}


def _record_state(eng):
    # Inside eng.run(): the app must see this engine registered and running.
    seen["batch_running_during_run"] = state.get("batch_running")
    seen["engine_during_run"] = state.get("auto_engine")


eng1 = FakeEngine(on_run=_record_state)
handoff: dict = {}


def _build_fn(job):
    built = handoff.pop(job.get("id"), None)
    if built is not None:
        return built
    s = (job.get("options") or {}).get("spec")
    if not s:
        return None
    return FakeEngine(assessment_id="rebuilt"), threading.Event()


run_fn = run_service.build_run_fn(state, lock, _build_fn)

jid = jobqueue.enqueue(target="https://ex.test", profile="active_controlled",
                       project_id=7, scan_id=42, assessment_id="a1",
                       options={"spec": {"target_str": "https://ex.test"}})
cancel1 = threading.Event()
handoff[jid] = (eng1, cancel1)

job = _run_one(run_fn)
check(job is not None and job["final_status"] == "done", "happy job completes done")
check(eng1.ran is True, "coordinator actually ran")
check(seen["engine_during_run"] is eng1, "engine registered in state during run")
check(seen["batch_running_during_run"] is True, "batch_running True during run")
check(state.get("batch_running") is False, "batch_running cleared after run")
check(state.get("auto_engine") is eng1, "auto_engine still the ran engine")
check(jobqueue.get(jid)["status"] == "done", "job row terminal=done")


# ----------------------------------------------------- C. route cancel honoured
_fresh_db("cancel.db")
state = {}
lock = threading.RLock()
eng2 = FakeEngine()
handoff = {}
run_fn = run_service.build_run_fn(state, lock, _build_fn)
jid = jobqueue.enqueue(target="t", options={"spec": {"target_str": "t"}})
cancel2 = threading.Event()
cancel2.set()                       # operator pressed Stop before the worker ran
handoff[jid] = (eng2, cancel2)
job = _run_one(run_fn)
check(eng2.ran is True, "engine ran even though cancel preset")
check(eng2.cancel_was_set_at_run is True, "run saw the ROUTE's cancel (not a fresh one)")
check(job["final_status"] == "canceled", "preset cancel -> job canceled")
check(state.get("batch_running") is False, "batch_running cleared after cancel")


# ------------------------------------------------- D. resume rebuilds from spec
_fresh_db("resume.db")
state = {}
lock = threading.RLock()
handoff = {}                        # empty -> simulate a restart (handoff lost)
run_fn = run_service.build_run_fn(state, lock, _build_fn)
jid = jobqueue.enqueue(target="https://ex.test",
                       options={"spec": {"target_str": "https://ex.test"}})
job = _run_one(run_fn)
check(job["final_status"] == "done", "resume job completes via rebuild")
check(isinstance(state.get("auto_engine"), FakeEngine), "rebuilt engine registered")
check(state["auto_engine"].assessment_id == "rebuilt", "rebuild path used, not handoff")


# -------------------------------------------------------- E. unbuildable -> fail
_fresh_db("nobuild.db")
state = {}
lock = threading.RLock()
run_fn = run_service.build_run_fn(state, lock, lambda job: None)
jid = jobqueue.enqueue(target="t", max_attempts=1, options={"spec": {}})
job = _run_one(run_fn)
check(job["final_status"] == "failed", "unbuildable job fails (not an infinite requeue)")


# --------------------------------------------------------- F. run raises -> fail
_fresh_db("raise.db")
state = {}
lock = threading.RLock()


def _boom(eng):
    raise RuntimeError("engine blew up mid-run")


eng3 = FakeEngine(on_run=_boom)
handoff = {}
run_fn = run_service.build_run_fn(state, lock, _build_fn)
jid = jobqueue.enqueue(target="t", max_attempts=1, options={"spec": {"target_str": "t"}})
handoff[jid] = (eng3, threading.Event())
job = _run_one(run_fn)
check(job["final_status"] == "failed", "raising run -> job failed")
check(state.get("batch_running") is False, "batch_running cleared even when run raises")


# ------------------------------------------------------- G. active_job_count
_fresh_db("count.db")
check(run_service.active_job_count() == 0, "no active jobs on a fresh queue")
jobqueue.enqueue(target="t", options={"spec": {}})
check(run_service.active_job_count() == 1, "one queued job counts as active")


print(f"run_service self-test PASS ({CHECKS} asserts)")
