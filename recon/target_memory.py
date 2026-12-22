"""Phase 7 — cross-run compounding memory (per-project, scope-aware).

Each assessment already persists its state to ``autonomous_assessments.memory_json``.
This module distills the PRIOR runs of the same project/scope into actionable
*prior knowledge* for a NEW run, so repeat assessments get smarter instead of
starting cold:

  * **previously_confirmed** — issues an earlier run PROVED (category + endpoint +
    parameter + WSTG), so the agent regression-checks the known-weak spots first;
  * **previously_vulnerable_params** — parameter names that were confirmed
    vulnerable before (a learned pattern to probe on sight);
  * **previously_false_positive** — endpoints an earlier run ruled out, so the
    agent does not re-chase and re-report them without new evidence;
  * **known_subdomains** — assets already discovered.

It reads the existing history (no new schema). The distillation is PURE and takes
injected rows, so it is unit-tested offline with fixtures (no DB, model, engine).
The prompt block is SECRET-FREE by construction: it carries only category /
endpoint / parameter / WSTG / title, never recorded request or response bytes.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from . import store

_HISTORY_LIMIT = 10
_MAX_CONFIRMED = 40
_MAX_FP = 40
_MAX_PARAMS = 40
_MAX_SUBS = 200


def _norm(s: Any) -> str:
    return (str(s or "")).strip().lower()


def _host_of(ref: str) -> str:
    """Bare lowercase host from a URL/endpoint; "" for a bare path or empty."""
    s = _norm(ref)
    if not s:
        return ""
    if "://" in s:
        return (urlsplit(s).hostname or "").lower()
    if s.startswith("/"):
        return ""
    first = s.split("/", 1)[0]
    return first.split(":", 1)[0] if ("." in first or ":" in first) else ""


def _host_in_scope(host: str, scope_hosts: set[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in scope_hosts)


def _endpoint_in_scope(endpoint: str, target: str, scope_hosts: set[str]) -> bool:
    """In scope when the endpoint's own host is authorized. Only when the endpoint
    carries NO host (a bare path) do we fall back to the prior run's target — so a
    different-host finding never rides in on a same-scope run's coattails."""
    if not scope_hosts:
        return True
    host = _host_of(endpoint)
    if host:
        return _host_in_scope(host, scope_hosts)
    return _norm(target) in scope_hosts


def _is_confirmed(cand: dict) -> bool:
    state = _norm(cand.get("state"))
    conf = _norm(cand.get("confidence"))
    if state == "false_positive":
        return False
    return state == "confirmed" or (not state and conf == "confirmed")


def _iter_candidates(mem: dict):
    cands = mem.get("candidates")
    if isinstance(cands, dict):
        return list(cands.values())
    if isinstance(cands, list):
        return cands
    return []


def distill_prior(rows: list[dict], scope_hosts: set[str] | None) -> dict[str, Any]:
    """Distill prior-run memory into per-target knowledge.

    ``rows`` is a list of ``{"target": str, "memory": {...}}`` (newest first, as
    the store holds them). ``scope_hosts`` filters to the authorized scope so one
    project's unrelated target does not leak into another's prior knowledge.
    """
    scope = {_norm(h) for h in (scope_hosts or set()) if _norm(h)}
    confirmed: list[dict] = []
    seen_conf: set[tuple] = set()
    fps: list[dict] = []
    seen_fp: set[tuple] = set()
    vuln_params: dict[str, int] = {}
    subs: set[str] = set()
    assessments = 0

    for row in rows or []:
        mem = row.get("memory") or {}
        if not isinstance(mem, dict) or not mem:
            continue
        assessments += 1
        target = row.get("target") or mem.get("target") or ""

        for cand in _iter_candidates(mem):
            if not isinstance(cand, dict) or not _is_confirmed(cand):
                continue
            endpoint = cand.get("endpoint") or cand.get("asset") or ""
            if not _endpoint_in_scope(endpoint, target, scope):
                continue
            key = (_norm(cand.get("category")), _norm(endpoint), _norm(cand.get("parameter")))
            if key in seen_conf:
                continue
            seen_conf.add(key)
            confirmed.append({
                "category": cand.get("category", ""),
                "title": cand.get("title", ""),
                "endpoint": endpoint,
                "parameter": cand.get("parameter", ""),
                "severity": _norm(cand.get("severity")) or "info",
                "wstg": cand.get("wstg", ""),
                "cwe": list(cand.get("cwe") or []),
                "last_seen": cand.get("updated", ""),
            })
            p = _norm(cand.get("parameter"))
            if p:
                vuln_params[p] = vuln_params.get(p, 0) + 1

        for fp in (mem.get("false_positives") or []):
            if not isinstance(fp, dict):
                continue
            endpoint = fp.get("endpoint") or ""
            if not _endpoint_in_scope(endpoint, target, scope):
                continue
            key = (_norm(endpoint), _norm(fp.get("title")))
            if key in seen_fp:
                continue
            seen_fp.add(key)
            fps.append({"endpoint": endpoint, "title": fp.get("title", ""),
                        "reason": fp.get("reason", "")})

        for s in ((mem.get("discovered_assets") or {}).get("subdomains") or []):
            sl = _norm(s)
            if not sl:
                continue
            if not scope or any(sl == h or sl.endswith("." + h) for h in scope):
                subs.add(s)

    params_ranked = [p for p, _ in sorted(vuln_params.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {
        "assessments_seen": assessments,
        "confirmed": confirmed[:_MAX_CONFIRMED],
        "false_positives": fps[:_MAX_FP],
        "vulnerable_params": params_ranked[:_MAX_PARAMS],
        "known_subdomains": sorted(subs)[:_MAX_SUBS],
    }


def prior_knowledge_block(distilled: dict | None) -> dict[str, Any]:
    """A compact, SECRET-FREE prior-knowledge block for the planner + ReAct prompts.

    Carries only category / endpoint / parameter / WSTG / title — never recorded
    request/response bytes — so no credential or secret can ride into a prompt."""
    if not distilled:
        return {}
    block: dict[str, Any] = {}
    conf = [{"category": c.get("category"), "endpoint": c.get("endpoint"),
             "parameter": c.get("parameter") or None, "wstg": c.get("wstg") or None}
            for c in distilled.get("confirmed", [])[:18]]
    if conf:
        block["previously_confirmed"] = conf
    if distilled.get("vulnerable_params"):
        block["previously_vulnerable_params"] = distilled["vulnerable_params"][:20]
    fps = [{"endpoint": f.get("endpoint"), "title": f.get("title")}
           for f in distilled.get("false_positives", [])[:15]]
    if fps:
        block["previously_false_positive"] = fps
    if distilled.get("known_subdomains"):
        block["known_subdomains_sample"] = distilled["known_subdomains"][:30]
    return block


def regression_tasks(distilled: dict | None, *, limit: int = 12) -> list[dict[str, Any]]:
    """Turn previously-confirmed issues into high-priority regression re-check
    tasks for ``AssessmentMemory.add_task`` — so a repeat run deterministically
    carries the known-weak spots as pending work (planner-visible, persisted in
    the resumable snapshot, shown in the UI), on top of the prompt knowledge.

    Pure: the engine calls ``add_task`` with each returned dict. Low priority
    number = higher precedence (memory sorts ascending), so these lead."""
    tasks: list[dict[str, Any]] = []
    for c in (distilled or {}).get("confirmed", [])[:limit]:
        endpoint = c.get("endpoint") or ""
        if not endpoint:
            continue
        cat = c.get("category") or "issue"
        param = c.get("parameter") or ""
        tid = "regression:" + _norm(cat) + ":" + _norm(endpoint) + (":" + _norm(param) if param else "")
        reason = (f"Previously CONFIRMED {cat}"
                  + (f" via parameter '{param}'" if param else "")
                  + " — re-verify it is still exploitable and re-prove with fresh evidence.")
        tasks.append({"id": tid, "action": "regression_recheck", "target": endpoint,
                      "reason": reason[:200], "priority": 10})
    return tasks


def load(project_id: int, scope_hosts: set[str] | None) -> dict[str, Any]:
    """Read the project's prior assessments from the store and distill them."""
    if not project_id:
        return distill_prior([], scope_hosts)
    rows: list[dict] = []
    with store.LOCK, store.connect() as c:
        res = c.execute(
            """SELECT target, memory_json FROM autonomous_assessments
               WHERE project_id=? ORDER BY id DESC LIMIT ?""",
            (project_id, _HISTORY_LIMIT),
        ).fetchall()
    for r in res:
        try:
            mem = json.loads(r["memory_json"] or "{}")
        except Exception:  # noqa: BLE001 - a corrupt row is skipped, not fatal
            mem = {}
        rows.append({"target": r["target"], "memory": mem})
    return distill_prior(rows, scope_hosts)


__all__ = ["distill_prior", "prior_knowledge_block", "regression_tasks", "load"]
