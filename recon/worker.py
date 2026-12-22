"""Phase 6 — worker runner for the durable assessment queue.

A worker claims a leased job from :mod:`recon.jobqueue`, runs the assessment, and
renews the lease while it works so a crash (not a clean finish) lets another
worker reclaim it. Workers are plain loops: run several threads in one process
with :class:`WorkerPool`, or start separate PROCESSES with
``python -m recon.worker`` (even on another host pointed at the same database) —
that is what moves assessments off the single Flask process.

The orchestration (reclaim -> claim -> run-with-heartbeat -> complete/requeue) is
driven through an injectable ``run_fn`` and clock, so it is unit-tested with a
fake runner — no engine, model, or Docker needed. :func:`default_job_runner` is
the real path and is imported lazily so this module stays cheap to import.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from typing import Any, Callable

from . import jobqueue

# run_fn returns a terminal status ('done'/'failed'/'canceled'), optionally with
# an error message: either "done" or ("failed", "reason").
RunFn = Callable[[dict], "str | tuple[str, str]"]


def _normalize_result(res: "str | tuple[str, str] | None") -> tuple[str, str]:
    if isinstance(res, tuple):
        status = str(res[0] or "done")
        error = str(res[1] if len(res) > 1 else "")
    else:
        status, error = str(res or "done"), ""
    if status not in jobqueue.TERMINAL:
        status = "done"
    return status, error


def _run_with_heartbeat(job: dict, run_fn: RunFn, worker_id: str, lease_s: int,
                        now_fn: Callable[[], float]) -> tuple[str, str]:
    """Run ``run_fn(job)`` while renewing the lease, so a long job keeps its claim
    and a crashed worker's job (no more heartbeats) becomes reclaimable."""
    holder: dict[str, Any] = {}

    def _target() -> None:
        try:
            holder["result"] = run_fn(job)
        except BaseException as exc:  # noqa: BLE001 - surfaced as a job failure
            holder["error"] = f"{type(exc).__name__}: {exc}"[:500]

    th = threading.Thread(target=_target, daemon=True)
    th.start()
    interval = max(1, lease_s // 3)
    while True:
        th.join(timeout=interval)
        if not th.is_alive():
            break
        jobqueue.heartbeat(job["id"], worker_id, lease_s=lease_s, now_fn=now_fn)
    if "error" in holder:
        raise RuntimeError(holder["error"])
    return _normalize_result(holder.get("result"))


def process_one(worker_id: str, run_fn: RunFn, *, lease_s: int = jobqueue.DEFAULT_LEASE_S,
                now_fn: Callable[[], float] = time.time,
                reclaim: bool = True) -> dict | None:
    """One cycle: reclaim stale jobs, claim one, run it, record the outcome.

    Returns the job dict processed (with ``final_status``), or None if the queue
    was empty. An exception from ``run_fn`` requeues the job (attempts remaining)
    or fails it — the worker never dies on a bad job.
    """
    if reclaim:
        jobqueue.reclaim_stale(now_fn=now_fn)
    job = jobqueue.claim(worker_id, lease_s=lease_s, now_fn=now_fn)
    if job is None:
        return None
    try:
        status, error = _run_with_heartbeat(job, run_fn, worker_id, lease_s, now_fn)
        jobqueue.complete(job["id"], status=status, error=error)
        job["final_status"] = status
    except Exception as exc:  # noqa: BLE001
        new = jobqueue.fail_or_requeue(job["id"], error=f"{type(exc).__name__}: {exc}"[:500],
                                       now_fn=now_fn)
        job["final_status"] = new or "failed"
    return job


class Worker:
    """A single worker loop. Call :meth:`serve` to run until ``stop`` is set."""

    def __init__(self, run_fn: RunFn, *, worker_id: str | None = None,
                 lease_s: int = jobqueue.DEFAULT_LEASE_S, poll_s: float = 2.0,
                 now_fn: Callable[[], float] = time.time):
        self.run_fn = run_fn
        self.worker_id = worker_id or f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.lease_s = int(lease_s)
        self.poll_s = float(poll_s)
        self.now_fn = now_fn
        self.processed = 0

    def run_once(self) -> dict | None:
        job = process_one(self.worker_id, self.run_fn, lease_s=self.lease_s,
                          now_fn=self.now_fn)
        if job is not None:
            self.processed += 1
        return job

    def serve(self, stop: Callable[[], bool] = lambda: False,
              idle_limit: int | None = None) -> int:
        """Loop until ``stop()`` is true (or, if set, ``idle_limit`` consecutive
        empty polls). Returns the number of jobs processed."""
        idle = 0
        while not stop():
            job = self.run_once()
            if job is None:
                idle += 1
                if idle_limit is not None and idle >= idle_limit:
                    break
                time.sleep(self.poll_s)
            else:
                idle = 0
        return self.processed


class WorkerPool:
    """Run ``n`` :class:`Worker` loops as threads in one process."""

    def __init__(self, run_fn: RunFn, n: int = 3, *,
                 lease_s: int = jobqueue.DEFAULT_LEASE_S, poll_s: float = 2.0):
        self.workers = [Worker(run_fn, lease_s=lease_s, poll_s=poll_s)
                        for _ in range(max(1, int(n)))]
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()

    def start(self) -> None:
        for w in self.workers:
            th = threading.Thread(target=w.serve, kwargs={"stop": self._stop.is_set},
                                  daemon=True, name=f"dast-worker-{w.worker_id}")
            th.start()
            self._threads.append(th)

    def stop(self, join: bool = True) -> None:
        self._stop.set()
        if join:
            for th in self._threads:
                th.join(timeout=5)

    @property
    def processed(self) -> int:
        return sum(w.processed for w in self.workers)


def default_job_runner(job: dict) -> tuple[str, str]:
    """Real path: run (or resume) one assessment described by a queue job.

    Resumes via the engine's ``from_assessment_id`` when the job already has an
    assessment id (so a reclaimed, half-finished assessment continues rather than
    restarting); otherwise starts a fresh coordinator run. The AI key is taken
    from the job options the server enqueued and is never logged here.
    """
    from . import store as _store
    from .autonomous_coordinator import AutonomousCoordinator
    from .utils import parse_targets

    opts = dict(job.get("options") or {})
    engine_options = dict(opts.get("engine_options") or {})
    engine_options.setdefault("profile", job.get("profile") or "active_controlled")

    project_id = job.get("project_id")
    scan_id = job.get("scan_id")
    if not scan_id and project_id:
        scan_id = _store.create_scan(project_id, job["target"], "autonomous",
                                     f"autonomous:{engine_options['profile']}")

    parsed = parse_targets(job["target"], allow_private=bool(opts.get("allow_private")),
                           resolve=False)
    targets = parsed.get("targets") or []
    if not targets:
        return "failed", f"no parseable target in {job['target']!r}"

    coord = AutonomousCoordinator(targets, scan_id=scan_id, project_id=project_id,
                                  engine_options=engine_options)
    coord.run()
    return "done", ""


def _main(argv: list[str] | None = None) -> int:
    import argparse

    from . import store as _store

    ap = argparse.ArgumentParser(description="ReconMaster durable assessment worker.")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("BTX_WORKERS", "3")))
    ap.add_argument("--lease", type=int, default=jobqueue.DEFAULT_LEASE_S)
    ap.add_argument("--poll", type=float, default=2.0)
    ap.add_argument("--once", action="store_true",
                    help="drain the queue and exit instead of serving forever")
    args = ap.parse_args(argv)

    _store.init_db()
    jobqueue.init_queue()
    print(f"[worker] db={_store.DB_PATH} workers={args.workers} lease={args.lease}s",
          flush=True)

    if args.once:
        w = Worker(default_job_runner, lease_s=args.lease, poll_s=args.poll)
        n = w.serve(idle_limit=1)
        print(f"[worker] drained {n} job(s)", flush=True)
        return 0

    pool = WorkerPool(default_job_runner, n=args.workers, lease_s=args.lease, poll_s=args.poll)
    pool.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[worker] stopping…", flush=True)
        pool.stop()
    return 0


__all__ = ["process_one", "Worker", "WorkerPool", "default_job_runner", "RunFn"]


if __name__ == "__main__":
    raise SystemExit(_main())
