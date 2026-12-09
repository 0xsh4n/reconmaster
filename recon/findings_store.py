"""Finding persistence + cross-scan history (PROMPT 10).

Keeps one row per (project, fingerprint) holding the latest state of each finding,
so a new scan can classify every current finding as **new**, **recurring** or
**changed**, and report findings that have since been **resolved** (seen before,
absent now). Evidence changes (severity/confidence/evidence text) flip a recurring
finding to ``changed``.
"""

from __future__ import annotations

import hashlib
from datetime import datetime

from . import store


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ehash(f: dict) -> str:
    raw = "|".join([f.get("severity", ""), f.get("confidence", ""), f.get("evidence", "")])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def init_db():
    with store.LOCK, store.connect() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id    INTEGER NOT NULL,
                scan_id       INTEGER,
                fingerprint   TEXT NOT NULL,
                category      TEXT, title TEXT, severity TEXT, confidence TEXT,
                asset         TEXT, endpoint TEXT, evidence TEXT, cve TEXT,
                evidence_hash TEXT,
                first_seen    TEXT, last_seen TEXT,
                status        TEXT,
                UNIQUE(project_id, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
            """
        )


def reconcile(project_id, scan_id, findings: list[dict]) -> dict:
    """Persist the current findings for a project; classify history status.

    Returns {status_counts, resolved} and mutates each finding dict in ``findings``
    in place to carry status / first_seen / last_seen.
    """
    if not project_id:
        for f in findings:
            f["status"] = "new"
        return {"status_counts": {"new": len(findings), "recurring": 0, "changed": 0, "resolved": 0},
                "resolved": []}

    now = _now()
    with store.LOCK, store.connect() as c:
        existing = {r["fingerprint"]: dict(r)
                    for r in c.execute("SELECT * FROM findings WHERE project_id=?", (project_id,))}
        new_fps = set()
        for f in findings:
            fp = f["fingerprint"]; new_fps.add(fp)
            eh = _ehash(f)
            prev = existing.get(fp)
            if prev:
                if prev.get("status") == "resolved":
                    status = "recurring"
                elif prev.get("evidence_hash") != eh:
                    status = "changed"
                else:
                    status = "recurring"
                f["first_seen"] = prev.get("first_seen") or now
                c.execute(
                    """UPDATE findings SET scan_id=?,category=?,title=?,severity=?,confidence=?,
                       asset=?,endpoint=?,evidence=?,cve=?,evidence_hash=?,last_seen=?,status=?
                       WHERE project_id=? AND fingerprint=?""",
                    (scan_id, f["category"], f["title"], f["severity"], f["confidence"],
                     f["asset"], f["endpoint"], f["evidence"], f.get("cve"), eh, now, status,
                     project_id, fp))
            else:
                status = "new"; f["first_seen"] = now
                c.execute(
                    """INSERT INTO findings(project_id,scan_id,fingerprint,category,title,severity,
                       confidence,asset,endpoint,evidence,cve,evidence_hash,first_seen,last_seen,status)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (project_id, scan_id, fp, f["category"], f["title"], f["severity"], f["confidence"],
                     f["asset"], f["endpoint"], f["evidence"], f.get("cve"), eh, now, now, status))
            f["status"] = status
            f["last_seen"] = now

        resolved = []
        for fp, prev in existing.items():
            if fp not in new_fps and prev.get("status") != "resolved":
                c.execute("UPDATE findings SET status='resolved' WHERE project_id=? AND fingerprint=?",
                          (project_id, fp))
                prev["status"] = "resolved"
                resolved.append({"fingerprint": fp, "title": prev.get("title"),
                                 "category": prev.get("category"), "severity": prev.get("severity"),
                                 "endpoint": prev.get("endpoint"), "first_seen": prev.get("first_seen"),
                                 "last_seen": prev.get("last_seen")})

    counts = {"new": 0, "recurring": 0, "changed": 0, "resolved": len(resolved)}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    return {"status_counts": counts, "resolved": resolved}
