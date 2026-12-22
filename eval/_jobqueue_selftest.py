"""Offline self-test for the Phase-6 durable job queue + worker runner:

    python -m eval._jobqueue_selftest

No model, no Docker, no network. Uses throwaway SQLite files and a fake clock to
exercise the full claim/lease/reclaim state machine and the worker orchestration
(claim -> run -> complete/requeue) with a stub runner.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Isolate the DB BEFORE importing store so no real reconmaster.db is touched.
_TMP = tempfile.mkdtemp(prefix="btx-jobq-")
os.environ["RECONMASTER_DB"] = str(Path(_TMP) / "q1.db")

from recon import store          # noqa: E402
from recon import jobqueue as jq  # noqa: E402
from recon import worker          # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def _fresh_db(name: str):
    store.DB_PATH = Path(_TMP) / name
    store.init_db()
    jq.init_queue()


def run() -> int:
    clock = {"t": 1000.0}
    now = lambda: clock["t"]  # noqa: E731

    # ================= queue state machine =================
    _fresh_db("q1.db")

    j_a = jq.enqueue(target="a.example.com", priority=50)
    j_b = jq.enqueue(target="b.example.com", priority=10)   # higher priority
    j_c = jq.enqueue(target="c.example.com", priority=50)
    check("three jobs queued", jq.stats()["queued"] == 3)

    # --- claim ordering: priority asc, then id ---
    c1 = jq.claim("w1", lease_s=100, now_fn=now)
    check("highest-priority job claimed first (b)", c1["target"] == "b.example.com")
    check("claim marks running + owner + attempt", c1["status"] == "running"
          and c1["worker"] == "w1" and c1["attempts"] == 1)
    c2 = jq.claim("w2", lease_s=100, now_fn=now)
    check("next claim is the older of equal priority (a)", c2["id"] == j_a)
    c3 = jq.claim("w3", lease_s=100, now_fn=now)
    check("third claim is c", c3["id"] == j_c)

    # --- exclusivity: nothing left to claim, no running job double-claimed ---
    check("empty queue -> claim returns None", jq.claim("w4", now_fn=now) is None)
    check("nothing stale yet -> reclaim 0", jq.reclaim_stale(now_fn=now) == 0)

    # --- heartbeat ownership ---
    check("owner can renew the lease", jq.heartbeat(j_b, "w1", lease_s=100, now_fn=now) is True)
    check("non-owner cannot renew", jq.heartbeat(j_b, "intruder", lease_s=100, now_fn=now) is False)

    # --- complete is terminal ---
    check("complete(done) succeeds", jq.complete(j_a, status="done") is True)
    check("completed job is done + finished", jq.get(j_a)["status"] == "done"
          and jq.get(j_a)["finished"])
    check("re-completing a done job is a no-op", jq.complete(j_a, status="failed") is False)

    # --- crash durability: expire leases, reclaim the lost jobs ---
    clock["t"] = 1300.0  # past both remaining leases (claimed @1000, lease 100)
    reclaimed = jq.reclaim_stale(now_fn=now)
    check("two lost jobs (b, c) reclaimed to the queue", reclaimed == 2)
    check("reclaimed jobs are queued again", jq.stats()["queued"] == 2)
    rc = jq.claim("w5", lease_s=100, now_fn=now)
    check("reclaimed job re-claimed with incremented attempts", rc["attempts"] == 2)

    # --- fail_or_requeue honours max_attempts (fresh DB: deterministic claims) ---
    _fresh_db("q1b.db")
    jx = jq.enqueue(target="x.example.com", max_attempts=2)
    jq.claim("wx", lease_s=100, now_fn=now)          # attempts -> 1
    check("under max -> requeued", jq.fail_or_requeue(jx, error="boom", now_fn=now) == "queued")
    jq.claim("wx", lease_s=100, now_fn=now)          # attempts -> 2
    check("at max -> failed", jq.fail_or_requeue(jx, error="boom again", now_fn=now) == "failed")
    check("failed job carries its error", "boom again" in jq.get(jx)["error"])

    # --- reclaim at exhausted attempts -> failed (not requeued) ---
    jy = jq.enqueue(target="y.example.com", max_attempts=1)
    jq.claim("wy", lease_s=50, now_fn=now)           # attempts -> 1 (== max)
    clock["t"] += 1000
    check("stale job with no attempts left is failed, not requeued",
          jq.reclaim_stale(now_fn=now) == 1 and jq.get(jy)["status"] == "failed")

    # --- cancel ---
    jz = jq.enqueue(target="z.example.com")
    check("queued job can be canceled", jq.cancel(jz) is True)
    check("canceled job is not claimable", jq.get(jz)["status"] == "canceled")

    # ================= worker orchestration =================
    _fresh_db("q2.db")
    clock["t"] = 5000.0

    ran: list[int] = []

    def ok_runner(job):
        ran.append(job["id"])
        return "done"

    jp = jq.enqueue(target="p.example.com")
    done_job = worker.process_one("wq", ok_runner, lease_s=100, now_fn=now)
    check("worker claims and runs the queued job", done_job is not None and ran == [jp])
    check("worker marks the job done", done_job["final_status"] == "done"
          and jq.get(jp)["status"] == "done")
    check("worker on an empty queue returns None",
          worker.process_one("wq", ok_runner, lease_s=100, now_fn=now) is None)

    # --- a raising runner never kills the worker: requeue then fail ---
    def boom_runner(job):
        raise ValueError("job blew up")

    jb2 = jq.enqueue(target="boom.example.com", max_attempts=2)
    r1 = worker.process_one("wq", boom_runner, lease_s=100, now_fn=now)
    check("failed run under max -> job requeued", r1["final_status"] == "queued")
    r2 = worker.process_one("wq", boom_runner, lease_s=100, now_fn=now)
    check("failed run at max -> job failed", r2["final_status"] == "failed"
          and jq.get(jb2)["status"] == "failed")

    # --- worker reclaims a crashed peer's job, then runs it ---
    jc2 = jq.enqueue(target="crash.example.com")
    jq.claim("dead-worker", lease_s=10, now_fn=now)   # claimed but never completed
    clock["t"] += 100                                  # its lease expires
    r3 = worker.process_one("live-worker", ok_runner, lease_s=100, now_fn=now)
    check("a live worker reclaims and finishes a crashed peer's job",
          r3 is not None and r3["id"] == jc2 and r3["final_status"] == "done")

    print(f"\njobqueue self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
