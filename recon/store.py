"""SQLite persistence for projects and scans.

A project groups related scans (e.g. one engagement / client). Each scan stores
its full result blob (including captured traffic and the event log) as JSON, so
history is browsable and re-exportable without re-running anything.

Connections are opened per call (simple and thread-safe for this workload).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

# Override with RECONMASTER_DB to use a different database file (e.g. for tests).
DB_PATH = Path(os.environ.get("RECONMASTER_DB")
               or (Path(__file__).resolve().parent.parent / "reconmaster.db"))
_LOCK = threading.RLock()


def _conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    # Multiple worker processes share this DB (see recon.jobqueue); WAL + a busy
    # timeout let their writes wait for each other instead of erroring out.
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


# Public alias so sibling modules (accounts, appsettings) share one DB + pragmas.
def connect():
    return _conn()


LOCK = _LOCK


def init_db():
    with _LOCK, _conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                name     TEXT NOT NULL,
                notes    TEXT DEFAULT '',
                created  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                target       TEXT NOT NULL,
                kind         TEXT,
                workflow     TEXT,
                status       TEXT DEFAULT 'queued',
                started      TEXT,
                finished     TEXT,
                summary      TEXT DEFAULT '',
                results_json TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
            CREATE TABLE IF NOT EXISTS autonomous_assessments (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id       INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                scan_id          INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                target           TEXT NOT NULL,
                profile          TEXT NOT NULL DEFAULT 'active_controlled',
                state            TEXT NOT NULL DEFAULT 'idle',
                phase            TEXT NOT NULL DEFAULT 'scope_validation',
                scope_json       TEXT DEFAULT '{}',
                plan_json        TEXT DEFAULT '{}',
                memory_json      TEXT DEFAULT '{}',
                graph_json       TEXT DEFAULT '{}',
                approval_json    TEXT DEFAULT '{}',
                created          TEXT NOT NULL,
                updated          TEXT NOT NULL,
                finished         TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_auto_project ON autonomous_assessments(project_id);
            CREATE TABLE IF NOT EXISTS autonomous_events (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id  INTEGER NOT NULL REFERENCES autonomous_assessments(id) ON DELETE CASCADE,
                ts             TEXT NOT NULL,
                kind           TEXT NOT NULL,
                phase          TEXT NOT NULL,
                summary        TEXT NOT NULL,
                rationale      TEXT DEFAULT '',
                tool           TEXT DEFAULT '',
                evidence_ref   TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_auto_events ON autonomous_events(assessment_id);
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


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------------ projects
def create_project(name: str, notes: str = "") -> dict:
    name = (name or "").strip() or "Untitled project"
    with _LOCK, _conn() as c:
        cur = c.execute(
            "INSERT INTO projects(name, notes, created) VALUES(?,?,?)",
            (name, notes.strip(), _now()),
        )
        c.commit()
        row = c.execute("SELECT * FROM projects WHERE id=?", (cur.lastrowid,)).fetchone()
        return dict(row) if row else None


def list_projects() -> list[dict]:
    with _LOCK, _conn() as c:
        rows = c.execute(
            """SELECT p.*, COUNT(s.id) AS scan_count,
                      MAX(s.started) AS last_scan
               FROM projects p LEFT JOIN scans s ON s.project_id = p.id
               GROUP BY p.id ORDER BY p.created DESC"""
        ).fetchall()
        return [dict(r) for r in rows]


def get_project(pid: int) -> dict | None:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        return dict(row) if row else None


def delete_project(pid: int) -> bool:
    with _LOCK, _conn() as c:
        cur = c.execute("DELETE FROM projects WHERE id=?", (pid,))
        return cur.rowcount > 0


# --------------------------------------------------------------------- scans
def create_scan(project_id: int, target: str, kind: str, workflow: str,
                config: dict | None = None) -> int:
    with _LOCK, _conn() as c:
        cur = c.execute(
            """INSERT INTO scans(project_id, target, kind, workflow, status, started, results_json)
               VALUES(?,?,?,?, 'running', ?, ?)""",
            (project_id, target, kind, workflow, _now(),
             json.dumps({"config": config or {}})),
        )
        return cur.lastrowid


def finish_scan(scan_id: int, status: str, results: dict, summary: str = ""):
    with _LOCK, _conn() as c:
        c.execute(
            """UPDATE scans SET status=?, finished=?, summary=?, results_json=?
               WHERE id=?""",
            (status, _now(), summary, json.dumps(results, default=str), scan_id),
        )


def list_scans(project_id: int) -> list[dict]:
    with _LOCK, _conn() as c:
        rows = c.execute(
            """SELECT id, project_id, target, kind, workflow, status,
                      started, finished, summary
               FROM scans WHERE project_id=? ORDER BY id DESC""",
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["results"] = json.loads(d.pop("results_json") or "{}")
        except Exception:
            d["results"] = {}
        return d


def delete_scan(scan_id: int) -> bool:
    with _LOCK, _conn() as c:
        cur = c.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        return cur.rowcount > 0
