"""Persistent, project-specific, scope-aware autonomous assessment memory.

Stores and retrieves:
  - Discovered assets and verified relationships
  - Completed test keys (to avoid redundant re-execution)
  - Tool execution summaries & failure records
  - Vulnerability candidates and validated findings (with lifecycle states)
  - False positives & skipped/failed investigation attempts
  - Previous decisions & unresolved investigation tasks
  - AI model, prompt version, and token usage metadata
  - Full resumable snapshot in SQLite (``autonomous_assessments`` + ``autonomous_events``)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import store
from .ai import redact_secret


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


FINDING_STATES = (
    "candidate",
    "testing",
    "confirmed",
    "needs_manual_verification",
    "false_positive",
    "resolved",
)


@dataclass
class AssessmentMemory:
    """In-memory + SQLite-backed assessment state for one autonomous run."""

    target: str = ""
    kind: str = "domain"
    project_id: int = 0
    assessment_id: int | None = None
    scan_id: int | None = None
    profile: str = "active_controlled"

    discovered_assets: dict[str, Any] = field(default_factory=dict)
    completed_phases: list[str] = field(default_factory=list)
    completed_tests: dict[str, dict[str, Any]] = field(default_factory=dict)
    tool_results: dict[str, dict[str, Any]] = field(default_factory=dict)
    failed_attempts: list[dict[str, Any]] = field(default_factory=list)

    # Candidates & validated findings keyed by stable candidate/finding id
    candidates: dict[str, dict[str, Any]] = field(default_factory=dict)
    false_positives: list[dict[str, Any]] = field(default_factory=list)

    unresolved_tasks: list[dict[str, Any]] = field(default_factory=list)
    previous_decisions: list[dict[str, Any]] = field(default_factory=list)
    asset_relationships: dict[str, list[str]] = field(default_factory=dict)
    skipped_reasons: dict[str, str] = field(default_factory=dict)

    model_metadata: dict[str, Any] = field(default_factory=dict)
    token_usage: dict[str, Any] = field(
        default_factory=lambda: {"prompt_tokens": 0, "completion_tokens": 0,
                                 "total_tokens": 0, "estimated_cost_usd": 0.0, "calls": 0}
    )

    def mark_test_completed(self, test_key: str, *, tool: str, status: str, summary: str = "") -> None:
        self.completed_tests[test_key] = {
            "tool": tool,
            "status": status,
            "summary": summary[:200],
            "at": _now(),
        }

    def is_test_completed(self, test_key: str) -> bool:
        rec = self.completed_tests.get(test_key)
        return bool(rec and rec.get("status") in ("done", "skipped"))

    def record_failure(self, tool: str, target: str, reason: str) -> None:
        self.failed_attempts.append({
            "tool": tool,
            "target": target,
            "reason": str(reason)[:240],
            "at": _now(),
        })
        if len(self.failed_attempts) > 100:
            self.failed_attempts = self.failed_attempts[-100:]

    def add_task(self, task_id: str, action: str, target: str, reason: str, priority: int = 50) -> None:
        for t in self.unresolved_tasks:
            if t.get("id") == task_id:
                return
        if self.is_test_completed(task_id):
            return
        self.unresolved_tasks.append({
            "id": task_id,
            "action": action,
            "target": target,
            "reason": reason[:200],
            "priority": priority,
            "added": _now(),
        })
        self.unresolved_tasks.sort(key=lambda x: x.get("priority", 50))

    def pop_task(self, task_id: str) -> None:
        self.unresolved_tasks = [t for t in self.unresolved_tasks if t.get("id") != task_id]

    def record_decision(self, phase: str, decision: str, rationale: str, tool: str = "") -> None:
        self.previous_decisions.append({
            "phase": phase,
            "decision": decision[:200],
            "rationale": rationale[:260],
            "tool": tool,
            "at": _now(),
        })
        if len(self.previous_decisions) > 120:
            self.previous_decisions = self.previous_decisions[-120:]

    def record_usage(self, usage: dict[str, Any] | None) -> None:
        if not usage:
            return
        self.token_usage["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        self.token_usage["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        self.token_usage["total_tokens"] += int(usage.get("total_tokens") or 0)
        self.token_usage["estimated_cost_usd"] = round(
            float(self.token_usage.get("estimated_cost_usd", 0) or 0)
            + float(usage.get("estimated_cost_usd") or 0), 6)
        self.token_usage["calls"] = int(self.token_usage.get("calls", 0) or 0) + 1

    def upsert_candidate(self, cand: dict[str, Any]) -> dict[str, Any]:
        cid = cand["id"]
        prev = self.candidates.get(cid)
        state = cand.get("state", "candidate")
        if state not in FINDING_STATES:
            state = "candidate"
        # Respect prior false-positive marking unless stronger new evidence arrives
        if prev and prev.get("state") == "false_positive" and state == "candidate":
            return prev
        entry = {
            "id": cid,
            "category": cand.get("category", "General"),
            "title": cand.get("title", "Potential issue"),
            "severity": (cand.get("severity") or "info").lower(),
            "confidence": cand.get("confidence", "needs-validation"),
            "state": state,
            "asset": cand.get("asset", self.target),
            "endpoint": cand.get("endpoint", ""),
            "parameter": cand.get("parameter", ""),
            "method": cand.get("method", ""),
            "why_suspicious": cand.get("why_suspicious", ""),
            "validation_method": cand.get("validation_method", ""),
            "evidence": cand.get("evidence", ""),
            "request_evidence": cand.get("request_evidence", ""),
            "response_evidence": cand.get("response_evidence", ""),
            "false_positive_notes": cand.get("false_positive_notes", ""),
            "description": cand.get("description", ""),
            "remediation": cand.get("remediation", ""),
            "references": list(cand.get("references") or []),
            "reproduction_steps": list(cand.get("reproduction_steps") or []),
            "cve": cand.get("cve"),
            "wstg": cand.get("wstg", ""),
            "cwe": list(cand.get("cwe") or []),
            "baseline": cand.get("baseline"),
            "source": cand.get("source", "autonomous"),
            "updated": _now(),
        }
        if prev:
            for k in ("why_suspicious", "validation_method", "evidence", "request_evidence",
                      "response_evidence", "false_positive_notes", "description", "remediation",
                      "cve", "wstg", "cwe", "baseline"):
                if not entry[k] and prev.get(k):
                    entry[k] = prev[k]
            if not entry["reproduction_steps"] and prev.get("reproduction_steps"):
                entry["reproduction_steps"] = prev["reproduction_steps"]
        self.candidates[cid] = entry
        if entry["state"] == "false_positive":
            self._record_fp(entry)
        return entry

    def _record_fp(self, entry: dict[str, Any]) -> None:
        if any(fp.get("id") == entry["id"] for fp in self.false_positives):
            return
        self.false_positives.append({
            "id": entry["id"],
            "title": entry.get("title", ""),
            "endpoint": entry.get("endpoint", ""),
            "reason": entry.get("false_positive_notes") or "Validation did not confirm.",
            "at": _now(),
        })

    def summary_for_ai(self) -> dict[str, Any]:
        """Compact, secret-free memory summary for modular AI prompts."""
        fp_ids = [fp.get("id") for fp in self.false_positives[-15:]]
        cands = []
        for c in list(self.candidates.values())[:25]:
            ev = c.get("evidence", "")
            if "secret" in (c.get("category", "").lower()):
                ev = redact_secret(ev)
            cands.append({
                "id": c["id"],
                "category": c["category"],
                "severity": c["severity"],
                "state": c["state"],
                "endpoint": c["endpoint"],
                "evidence": ev[:120],
            })
        return {
            "target": self.target,
            "kind": self.kind,
            "profile": self.profile,
            "completed_phases": list(self.completed_phases),
            "completed_test_count": len(self.completed_tests),
            "completed_tests_sample": list(self.completed_tests.keys())[-25:],
            "pending_tasks": self.unresolved_tasks[:12],
            "candidates": cands,
            "false_positive_ids": fp_ids,
            "recent_decisions": self.previous_decisions[-8:],
            "failed_attempts": self.failed_attempts[-6:],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "project_id": self.project_id,
            "assessment_id": self.assessment_id,
            "scan_id": self.scan_id,
            "profile": self.profile,
            "discovered_assets": self.discovered_assets,
            "completed_phases": list(self.completed_phases),
            "completed_tests": self.completed_tests,
            "tool_results": self.tool_results,
            "failed_attempts": self.failed_attempts,
            "candidates": self.candidates,
            "false_positives": self.false_positives,
            "unresolved_tasks": self.unresolved_tasks,
            "previous_decisions": self.previous_decisions,
            "asset_relationships": self.asset_relationships,
            "skipped_reasons": self.skipped_reasons,
            "model_metadata": self.model_metadata,
            "token_usage": self.token_usage,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AssessmentMemory":
        m = cls()
        if not data:
            return m
        for k in (
            "target", "kind", "project_id", "assessment_id", "scan_id", "profile",
            "discovered_assets", "completed_phases", "completed_tests", "tool_results",
            "failed_attempts", "candidates", "false_positives", "unresolved_tasks",
            "previous_decisions", "asset_relationships", "skipped_reasons",
            "model_metadata", "token_usage",
        ):
            if k in data and data[k] is not None:
                setattr(m, k, data[k])
        return m


# --------------------------------------------------------------------------- #
# SQLite persistence helpers
# --------------------------------------------------------------------------- #
def create_assessment(
    project_id: int,
    scan_id: int | None,
    target: str,
    profile: str,
    scope: dict[str, Any],
) -> int:
    now = _now()
    with store.LOCK, store.connect() as c:
        cur = c.execute(
            """INSERT INTO autonomous_assessments
               (project_id, scan_id, target, profile, state, phase, scope_json,
                plan_json, memory_json, graph_json, approval_json, created, updated)
               VALUES (?, ?, ?, ?, 'idle', 'scope_validation', ?, '{}', '{}', '{}', '{}', ?, ?)""",
            (project_id, scan_id, target, profile, json.dumps(scope, default=str), now, now),
        )
        return int(cur.lastrowid)


def save_assessment(
    assessment_id: int,
    *,
    state: str,
    phase: str,
    plan: dict[str, Any],
    memory: AssessmentMemory,
    graph: dict[str, Any],
    approval: dict[str, Any] | None = None,
    finished: bool = False,
) -> None:
    now = _now()
    with store.LOCK, store.connect() as c:
        c.execute(
            """UPDATE autonomous_assessments
               SET state=?, phase=?, plan_json=?, memory_json=?, graph_json=?,
                   approval_json=?, updated=?, finished=COALESCE(?, finished)
               WHERE id=?""",
            (
                state,
                phase,
                json.dumps(plan, default=str),
                json.dumps(memory.to_dict(), default=str),
                json.dumps(graph, default=str),
                json.dumps(approval or {}, default=str),
                now,
                now if finished else None,
                assessment_id,
            ),
        )


def log_event(
    assessment_id: int | None,
    kind: str,
    phase: str,
    summary: str,
    *,
    rationale: str = "",
    tool: str = "",
    evidence_ref: str = "",
) -> dict[str, Any]:
    ts = datetime.now().strftime("%H:%M:%S")
    ev = {
        "ts": ts,
        "kind": kind.upper(),
        "phase": phase,
        "summary": summary,
        "rationale": rationale,
        "tool": tool,
        "evidence_ref": evidence_ref,
    }
    if assessment_id:
        with store.LOCK, store.connect() as c:
            c.execute(
                """INSERT INTO autonomous_events
                   (assessment_id, ts, kind, phase, summary, rationale, tool, evidence_ref)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (assessment_id, ts, ev["kind"], phase, summary, rationale, tool, evidence_ref),
            )
    return ev


def get_assessment(assessment_id: int) -> dict[str, Any] | None:
    with store.LOCK, store.connect() as c:
        row = c.execute(
            "SELECT * FROM autonomous_assessments WHERE id=?", (assessment_id,)
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        for col, dest in (
            ("scope_json", "scope"),
            ("plan_json", "plan"),
            ("memory_json", "memory"),
            ("graph_json", "graph"),
            ("approval_json", "approval"),
        ):
            try:
                d[dest] = json.loads(d.pop(col) or "{}")
            except Exception:
                d[dest] = {}
        events = c.execute(
            """SELECT ts, kind, phase, summary, rationale, tool, evidence_ref
               FROM autonomous_events WHERE assessment_id=? ORDER BY id ASC""",
            (assessment_id,),
        ).fetchall()
        d["events"] = [dict(e) for e in events]
        return d


def list_assessments(project_id: int) -> list[dict[str, Any]]:
    with store.LOCK, store.connect() as c:
        rows = c.execute(
            """SELECT id, project_id, scan_id, target, profile, state, phase,
                      created, updated, finished
               FROM autonomous_assessments WHERE project_id=? ORDER BY id DESC""",
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def load_project_prior_memory(project_id: int, scope_hosts: set[str]) -> dict[str, Any]:
    """Retrieve prior false positives and known assets for this project & scope."""
    prior_fps: list[dict[str, Any]] = []
    known_subdomains: set[str] = set()
    if not project_id:
        return {"false_positives": [], "known_subdomains": []}
    with store.LOCK, store.connect() as c:
        rows = c.execute(
            """SELECT target, memory_json FROM autonomous_assessments
               WHERE project_id=? ORDER BY id DESC LIMIT 10""",
            (project_id,),
        ).fetchall()
    for r in rows:
        try:
            mem = json.loads(r["memory_json"] or "{}")
        except Exception:
            continue
        for fp in mem.get("false_positives") or []:
            ep = (fp.get("endpoint") or "").lower()
            if not scope_hosts or any(h in ep for h in scope_hosts) or (r["target"] in scope_hosts):
                prior_fps.append(fp)
        subs = ((mem.get("discovered_assets") or {}).get("subdomains") or [])
        for s in subs:
            if not scope_hosts or any(s == h or s.endswith("." + h) for h in scope_hosts):
                known_subdomains.add(s)
    return {
        "false_positives": prior_fps[:50],
        "known_subdomains": sorted(known_subdomains)[:200],
    }
