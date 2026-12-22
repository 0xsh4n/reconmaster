"""Phase 6 — a durable, multi-process job queue for assessments.

The app used to run every assessment inside the Flask process on an in-memory
thread pool: nothing survived a crash or a restart, and throughput was capped at
one machine's process. This module turns the existing SQLite database into a
crash-durable work queue that any number of worker PROCESSES (on this host, or
another pointed at the same DB) can share safely:

  * **Atomic leased claim.** A worker claims the oldest eligible job inside a
    ``BEGIN IMMEDIATE`` transaction, so two workers never take the same job even
    across processes (SQLite's write lock serialises the select+update).
  * **Crash durability via leases.** A claimed job carries a lease. A worker that
    dies stops renewing it; once the lease expires, :func:`reclaim_stale` returns
    the job to the queue (or fails it after ``max_attempts``). Combined with the
    engine's existing ``from_assessment_id`` resume, an interrupted assessment is
    picked up again rather than lost.
  * **Portable.** Plain SQL on the existing connection (WAL + busy-timeout); the
    schema and queries port to Postgres later with no model change.

The claim/lease/reclaim state machine is pure SQL with an injectable clock, so it
is unit-tested without workers, Docker, or a model. Running the claimed job is
the worker's concern (see :mod:`recon.worker`); this module only owns the queue.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any, Callable

from . import store

# Job lifecycle:
#   queued  -> running (claimed, leased) -> done | failed | canceled
#   running -> queued  (lease expired & attempts left: reclaimed)
#   running -> failed  (lease expired & no attempts left)
STATUSES = ("queued", "running", "done", "failed", "canceled")
TERMINAL = ("done", "failed", "canceled")

DEFAULT_LEASE_S = 600
DEFAULT_MAX_ATTEMPTS = 3


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_queue() -> None:
    """Create the jobs table (idempotent). Safe to call alongside store.init_db."""
    with store.LOCK, store.connect() as c:
        c.execute("PRAGMA busy_timeout=30000")
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_jobs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id    INTEGER,
                scan_id       INTEGER,
                assessment_id INTEGER,
                target        TEXT NOT NULL,
                profile       TEXT NOT NULL DEFAULT 'active_controlled',
                options_json  TEXT NOT NULL DEFAULT '{}',
                priority      INTEGER NOT NULL DEFAULT 50,
                status        TEXT NOT NULL DEFAULT 'queued',
                worker        TEXT NOT NULL DEFAULT '',
                attempts      INTEGER NOT NULL DEFAULT 0,
                max_attempts  INTEGER NOT NULL DEFAULT 3,
                lease_expires REAL NOT NULL DEFAULT 0,
                error         TEXT NOT NULL DEFAULT '',
                created       TEXT NOT NULL,
                updated       TEXT NOT NULL,
                finished      TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_claim ON scan_jobs(status, priority, id);
            """
        )
        c.commit()


def _row(r) -> dict[str, Any]:
    d = dict(r)
    try:
        d["options"] = json.loads(d.pop("options_json") or "{}")
    except Exception:
        d["options"] = {}
    return d


def enqueue(*, target: str, profile: str = "active_controlled",
            project_id: int | None = None, scan_id: int | None = None,
            assessment_id: int | None = None, options: dict | None = None,
            priority: int = 50, max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> int:
    """Add a job and return its id. Lower ``priority`` numbers run first."""
    target = (target or "").strip()
    if not target:
        raise ValueError("enqueue requires a target")
    now = _now_str()
    with store.LOCK, store.connect() as c:
        cur = c.execute(
            """INSERT INTO scan_jobs(project_id, scan_id, assessment_id, target,
                   profile, options_json, priority, status, max_attempts, created, updated)
               VALUES(?,?,?,?,?,?,?, 'queued', ?,?,?)""",
            (project_id, scan_id, assessment_id, target, profile,
             json.dumps(options or {}, default=str), int(priority),
             max(1, int(max_attempts)), now, now),
        )
        c.commit()
        return int(cur.lastrowid)


def claim(worker: str, *, lease_s: int = DEFAULT_LEASE_S,
          now_fn: Callable[[], float] = time.time) -> dict[str, Any] | None:
    """Atomically claim the oldest queued job for ``worker``; None if none waiting.

    The ``BEGIN IMMEDIATE`` write lock makes the select-then-update indivisible,
    so concurrent workers (threads or processes) can never claim the same job.
    """
    worker = (worker or "worker").strip()
    now = float(now_fn())
    with store.LOCK, store.connect() as c:
        c.execute("PRAGMA busy_timeout=30000")
        try:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute(
                """SELECT * FROM scan_jobs WHERE status='queued'
                   ORDER BY priority ASC, id ASC LIMIT 1"""
            ).fetchone()
            if r is None:
                c.execute("COMMIT")
                return None
            c.execute(
                """UPDATE scan_jobs SET status='running', worker=?, attempts=attempts+1,
                       lease_expires=?, updated=? WHERE id=?""",
                (worker, now + lease_s, _now_str(), r["id"]),
            )
            c.execute("COMMIT")
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            raise
        return _row(c.execute("SELECT * FROM scan_jobs WHERE id=?", (r["id"],)).fetchone())


def heartbeat(job_id: int, worker: str, *, lease_s: int = DEFAULT_LEASE_S,
              now_fn: Callable[[], float] = time.time) -> bool:
    """Extend a running job's lease. Only the owning worker may renew it."""
    now = float(now_fn())
    with store.LOCK, store.connect() as c:
        cur = c.execute(
            """UPDATE scan_jobs SET lease_expires=?, updated=?
               WHERE id=? AND worker=? AND status='running'""",
            (now + lease_s, _now_str(), int(job_id), (worker or "").strip()),
        )
        c.commit()
        return cur.rowcount > 0


def complete(job_id: int, *, status: str = "done", error: str = "") -> bool:
    """Mark a job terminal (done/failed/canceled) and clear its lease."""
    if status not in TERMINAL:
        raise ValueError(f"complete() status must be one of {TERMINAL}")
    with store.LOCK, store.connect() as c:
        cur = c.execute(
            """UPDATE scan_jobs SET status=?, error=?, lease_expires=0,
                   updated=?, finished=? WHERE id=? AND status NOT IN ('done','canceled')""",
            (status, str(error or "")[:1000], _now_str(), _now_str(), int(job_id)),
        )
        c.commit()
        return cur.rowcount > 0


def fail_or_requeue(job_id: int, *, error: str = "",
                    now_fn: Callable[[], float] = time.time) -> str:
    """A worker hit an error: requeue the job if attempts remain, else fail it.

    Returns the new status ('queued' or 'failed'). Unknown/terminal job -> ''.
    """
    with store.LOCK, store.connect() as c:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("BEGIN IMMEDIATE")
        try:
            r = c.execute("SELECT attempts, max_attempts, status FROM scan_jobs WHERE id=?",
                          (int(job_id),)).fetchone()
            if r is None or r["status"] in TERMINAL:
                c.execute("COMMIT")
                return ""
            if int(r["attempts"]) >= int(r["max_attempts"]):
                new = "failed"
                c.execute(
                    """UPDATE scan_jobs SET status='failed', error=?, lease_expires=0,
                           updated=?, finished=? WHERE id=?""",
                    (str(error or "")[:1000], _now_str(), _now_str(), int(job_id)),
                )
            else:
                new = "queued"
                c.execute(
                    """UPDATE scan_jobs SET status='queued', worker='', lease_expires=0,
                           error=?, updated=? WHERE id=?""",
                    (str(error or "")[:1000], _now_str(), int(job_id)),
                )
            c.execute("COMMIT")
            return new
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            raise


def reclaim_stale(*, now_fn: Callable[[], float] = time.time) -> int:
    """Return crashed workers' jobs to the queue (crash durability).

    A running job whose lease has expired is requeued (attempts remaining) or
    failed (none left). Returns the number of jobs reclaimed or failed.
    """
    now = float(now_fn())
    reclaimed = 0
    with store.LOCK, store.connect() as c:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("BEGIN IMMEDIATE")
        try:
            rows = c.execute(
                """SELECT id, attempts, max_attempts FROM scan_jobs
                   WHERE status='running' AND lease_expires > 0 AND lease_expires < ?""",
                (now,),
            ).fetchall()
            for r in rows:
                if int(r["attempts"]) >= int(r["max_attempts"]):
                    c.execute(
                        """UPDATE scan_jobs SET status='failed', lease_expires=0,
                               error='lease expired (worker lost); attempts exhausted',
                               updated=?, finished=? WHERE id=?""",
                        (_now_str(), _now_str(), r["id"]),
                    )
                else:
                    c.execute(
                        """UPDATE scan_jobs SET status='queued', worker='', lease_expires=0,
                               error='lease expired (worker lost); requeued',
                               updated=? WHERE id=?""",
                        (_now_str(), r["id"]),
                    )
                reclaimed += 1
            c.execute("COMMIT")
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            raise
    return reclaimed


def cancel(job_id: int) -> bool:
    """Cancel a job that has not already finished."""
    with store.LOCK, store.connect() as c:
        cur = c.execute(
            """UPDATE scan_jobs SET status='canceled', lease_expires=0,
                   updated=?, finished=? WHERE id=? AND status NOT IN ('done','failed','canceled')""",
            (_now_str(), _now_str(), int(job_id)),
        )
        c.commit()
        return cur.rowcount > 0


def get(job_id: int) -> dict[str, Any] | None:
    with store.LOCK, store.connect() as c:
        r = c.execute("SELECT * FROM scan_jobs WHERE id=?", (int(job_id),)).fetchone()
        return _row(r) if r else None


def list_jobs(status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    with store.LOCK, store.connect() as c:
        if status:
            rows = c.execute(
                "SELECT * FROM scan_jobs WHERE status=? ORDER BY id DESC LIMIT ?",
                (status, int(limit)),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM scan_jobs ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [_row(r) for r in rows]


def stats() -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    with store.LOCK, store.connect() as c:
        for r in c.execute("SELECT status, COUNT(*) AS n FROM scan_jobs GROUP BY status"):
            out[r["status"]] = int(r["n"])
    return out


__all__ = ["init_queue", "enqueue", "claim", "heartbeat", "complete",
           "fail_or_requeue", "reclaim_stale", "cancel", "get", "list_jobs",
           "stats", "STATUSES", "TERMINAL", "DEFAULT_LEASE_S", "DEFAULT_MAX_ATTEMPTS"]
