"""Coordinate independent, bounded autonomous DAST workers for one assessment."""

from __future__ import annotations

import threading
import secrets
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from . import methodology, store
from . import tools as toolbox
from . import findings_store
from .autonomous_engine import AutonomousEngine, ScopeGuard
from .subagents import MANAGER as SUBAGENT_MANAGER
from .utils import Target


MAX_TARGET_WORKERS = 3


class AutonomousCoordinator:
    """One durable assessment composed of isolated per-target engines."""

    def __init__(self, targets: list[Target], *, scan_id: int, project_id: int,
                 engine_options: dict[str, Any], max_workers: int = MAX_TARGET_WORKERS,
                 proxy_manager=None, proxy_state: dict | None = None, intercept_store=None):
        self.targets = list(targets)
        self.scan_id = scan_id
        self.project_id = project_id
        self.engine_options = dict(engine_options)
        self.proxy_manager = proxy_manager
        self.proxy_state = proxy_state if proxy_state is not None else {}
        self.intercept_store = intercept_store
        self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._started_clock = time.monotonic()
        self.scope = ScopeGuard(
            self.targets,
            profile=self.engine_options.get("profile", "active_controlled"),
            allow_private=self.engine_options.get("allow_private", False),
            excluded_assets=self.engine_options.get("excluded_assets"),
            test_identities=self.engine_options.get("test_identities"),
            require_approval=self.engine_options.get("require_approval", True),
            program_scope=self.engine_options.get("program_scope"),
        )
        self.max_workers = max(1, min(int(max_workers), MAX_TARGET_WORKERS, len(self.targets) or 1))
        self.engines: dict[str, AutonomousEngine] = {}
        self.target_status: dict[str, dict[str, Any]] = {
            t.value: {"target": t.value, "kind": t.kind, "status": "queued",
                      "phase": "queued", "progress": "Queued"}
            for t in self.targets
        }
        self.status = "queued"
        self.agent_state = "queued"
        self.phase = "scope_validation"
        self.progress = f"0/{len(self.targets)} targets started"
        self.events: list[dict[str, Any]] = []
        self._lock = threading.RLock()
        self._cancel = threading.Event()
        self._paused = False
        self._finished = False
        self.results: dict[str, Any] = {
            "assessment_mode": "autonomous",
            "targets": [t.value for t in self.targets],
            "target_runs": [],
            "candidates": [],
            "assessment": {"findings": [], "counts": {}, "total": 0},
        }

    def _run_target(self, target: Target) -> dict[str, Any]:
        key = target.value
        with self._lock:
            if self._cancel.is_set():
                self.target_status[key].update(status="stopped", phase="cancelled", progress="Cancelled before start")
                return {}
            self.target_status[key].update(status="running", phase="starting", progress="Starting target worker")
            engine = AutonomousEngine(target, project_id=self.project_id, scan_id=self.scan_id,
                                      persist_scan=False,
                                      reconcile_findings=False,
                                      **self.engine_options)
            self.engines[key] = engine
            proxy_url = self.proxy_state.get("proxy_url")
            if proxy_url:
                engine.executor.session.proxies.update({"http": proxy_url, "https": proxy_url})
            if self._paused:
                engine.pause()
        try:
            result = engine.run(cancel=self._cancel.is_set)
            status = engine.status
            with self._lock:
                self.target_status[key].update(status=status, phase=engine.phase.value,
                                               progress=engine.progress,
                                               assessment_id=engine.assessment_id)
            return result
        except Exception as exc:  # keep one target failure from suppressing siblings
            with self._lock:
                self.target_status[key].update(status="error", phase="worker_error",
                                               progress=str(exc)[:240])
            return {"target": key, "error": str(exc)[:240], "assessment_mode": "autonomous"}

    def run(self, cancel: Callable[[], bool] = lambda: False) -> dict[str, Any]:
        self.status = "running"
        self.agent_state = "running"
        outcomes: dict[str, dict[str, Any]] = {}
        try:
            self._start_proxy()
            with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="dast-target") as pool:
                futures = {pool.submit(self._run_target, t): t for t in self.targets}
                for future in as_completed(futures):
                    if cancel():
                        self._cancel.set()
                    target = futures[future]
                    try:
                        outcomes[target.value] = future.result()
                    except Exception as exc:
                        outcomes[target.value] = {"target": target.value, "error": str(exc)[:240]}
                    self._refresh_live(outcomes)
            self.results = self._aggregate(outcomes)
            assessment = self.results.get("assessment") or {}
            hist = findings_store.reconcile(self.project_id, self.scan_id,
                                            assessment.get("findings") or [])
            assessment["status_counts"] = hist["status_counts"]
            assessment["resolved"] = hist["resolved"]
            methodology.record_autonomous(self.results)
            self.results["methodology"] = methodology.recommend()
            terminal = [x["status"] for x in self.target_status.values()]
            self.status = "stopped" if self._cancel.is_set() else ("error" if all(s == "error" for s in terminal) else "done")
            self.agent_state = "cancelled" if self.status == "stopped" else ("error" if self.status == "error" else "completed")
            self.progress = f"{sum(s in ('done', 'error', 'stopped') for s in terminal)}/{len(terminal)} targets finished"
        except Exception as exc:
            self.status, self.agent_state = "error", "error"
            self.results["error"] = str(exc)[:300]
        finally:
            self._stop_proxy()
            if self.intercept_store:
                self.results["proxy_traffic"] = self.intercept_store.flows(limit=500)
                self.results["proxy_stats"] = self.intercept_store.stats()
            self.results["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.results["duration"] = round(time.monotonic() - self._started_clock, 1)
            self._finished = True
            store.finish_scan(self.scan_id, self.status, self.results,
                              f"{len(self.results.get('targets') or [])} target(s); "
                              f"{(self.results.get('assessment') or {}).get('total', 0)} verified DAST finding(s)")
        return self.results

    def _start_proxy(self) -> None:
        if not self.proxy_manager:
            return
        token = secrets.token_urlsafe(32)
        self.proxy_state.update(intercept_token=token, intercept_scope=self.scope, proxy_url="")
        if self.intercept_store:
            self.intercept_store.clear()
        try:
            toolbox.ensure_up()
            result = self.proxy_manager.start(token=token, mode="docker")
        except Exception as exc:
            result = {"ok": False, "error": str(exc)[:240]}
        self.proxy_state["proxy_status"] = result
        if result.get("ok"):
            self.proxy_state["proxy_url"] = result.get("proxy_url") or "http://127.0.0.1:8080"
            self.results["proxy"] = {"enabled": True, "url": self.proxy_state["proxy_url"]}
        else:
            self.results["proxy"] = {"enabled": False, "reason": result.get("error", "proxy unavailable")}

    def _stop_proxy(self) -> None:
        if not self.proxy_manager:
            return
        try:
            self.proxy_manager.stop()
        except Exception:
            pass
        self.proxy_state.update(intercept_token="", intercept_scope=None, proxy_url="")

    def _refresh_live(self, outcomes: dict[str, dict[str, Any]]) -> None:
        with self._lock:
            for key, engine in self.engines.items():
                snap = engine.snapshot()
                self.target_status[key].update(status=snap.get("status", "running"),
                                               phase=snap.get("phase", ""),
                                               progress=snap.get("progress", ""),
                                               assessment_id=snap.get("assessment_id"))
            self.progress = f"{sum(x['status'] == 'done' for x in self.target_status.values())}/{len(self.targets)} targets complete; " \
                            f"{sum(x['status'] == 'running' for x in self.target_status.values())} active"
            self.phase = next((x.get("phase") for x in self.target_status.values()
                               if x.get("status") == "running"), "report_generation")
            self.events = sorted(
                [ev for e in self.engines.values() for ev in e.events],
                key=lambda ev: ev.get("ts", ""),
            )[-500:]
            self.results = self._aggregate(outcomes)

    def _aggregate(self, outcomes: dict[str, dict[str, Any]]) -> dict[str, Any]:
        target_runs, findings, traffic, subagents, tool_runs, logs = [], {}, [], {}, [], []
        tool_outputs: dict[str, Any] = {}
        spiders = []
        checklist_items, checklist_counts = [], {}
        graph_nodes: dict[str, dict[str, Any]] = {}
        graph_edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        for target in self.targets:
            key = target.value
            engine = self.engines.get(key)
            snap = engine.snapshot() if engine else {}
            result = outcomes.get(key) or snap.get("results") or (engine.results if engine else {})
            target_runs.append({**self.target_status[key],
                                "findings": ((result.get("assessment") or {}).get("findings") or []),
                                "error": result.get("error", "")})
            for finding in (result.get("assessment") or {}).get("findings") or []:
                findings.setdefault(finding.get("fingerprint") or f"{finding.get('asset')}|{finding.get('title')}", finding)
            traffic.extend(result.get("traffic") or [])
            tool_runs.extend(result.get("tool_runs") or [])
            for name, output in (result.get("tools") or {}).items():
                tool_outputs[f"{key}:{name}"] = output
            if result.get("spider"):
                spiders.append({"target": key, **result["spider"]})
            target_checklist = result.get("checklist") or {}
            for item in target_checklist.get("items") or []:
                checklist_items.append({"target": key, **item})
            for name, count in (target_checklist.get("counts") or {}).items():
                checklist_counts[name] = checklist_counts.get(name, 0) + int(count or 0)
            for entry in snap.get("log") or result.get("log") or []:
                logs.append({"target": key, **entry})
            target_graph = result.get("attack_graph") or snap.get("graph") or {}
            for node in target_graph.get("nodes") or []:
                node_id = node.get("id")
                if not node_id:
                    continue
                if node_id not in graph_nodes:
                    graph_nodes[node_id] = dict(node)
                else:
                    evidence = list(graph_nodes[node_id].get("evidence") or [])
                    graph_nodes[node_id]["evidence"] = list(dict.fromkeys(
                        evidence + list(node.get("evidence") or [])
                    ))
            for edge in target_graph.get("edges") or []:
                edge_key = (edge.get("src"), edge.get("rel"), edge.get("dst"))
                if all(edge_key) and edge_key not in graph_edges:
                    graph_edges[edge_key] = dict(edge)
            for agent in result.get("subagents") or []:
                if agent.get("id"):
                    subagents[agent["id"]] = agent
        finding_rows = sorted(findings.values(), key=lambda f: f.get("severity", "info"))
        counts: dict[str, int] = {}
        for finding in finding_rows:
            sev = finding.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
        entity_counts: dict[str, int] = {}
        for node in graph_nodes.values():
            kind = node.get("kind", "unknown")
            entity_counts[kind] = entity_counts.get(kind, 0) + 1
        graph = {
            "nodes": list(graph_nodes.values())[:2000],
            "edges": list(graph_edges.values())[:4000],
            "summary": {"total_nodes": len(graph_nodes), "total_edges": len(graph_edges),
                        "entity_counts": entity_counts},
        }
        checklist_result = None
        if checklist_items:
            total_checks = sum(checklist_counts.values())
            checklist_result = {
                "items": checklist_items,
                "counts": checklist_counts,
                "total": total_checks,
                "covered_pct": round(100 * checklist_counts.get("covered", 0) / max(total_checks, 1)),
            }
        return {
            "assessment_mode": "autonomous",
            "profile": self.engine_options.get("profile", "active_controlled"),
            "workflow": f"autonomous:{self.engine_options.get('profile', 'active_controlled')}",
            "target": self.targets[0].value if self.targets else "",
            "kind": self.targets[0].kind if self.targets else "domain",
            "started": self.started_at,
            "finished": (self.results.get("finished") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")) if self._finished else "",
            "duration": self.results.get("duration", round(time.monotonic() - self._started_clock, 1)),
            "scope": self.scope.to_dict(),
            "proxy": self.results.get("proxy", {}),
            "proxy_traffic": self.intercept_store.flows(limit=300) if self.intercept_store else [],
            "proxy_stats": self.intercept_store.stats() if self.intercept_store else {},
            "targets": [t.value for t in self.targets],
            "target_runs": target_runs,
            "candidates": finding_rows,
            "assessment": {
                **{k: v for k, v in (self.results.get("assessment") or {}).items()
                   if k not in ("findings", "counts", "total")},
                "findings": finding_rows, "counts": counts, "total": len(finding_rows),
            },
            "traffic": traffic[-500:],
            "tool_runs": tool_runs[-1000:],
            "tools": tool_outputs,
            "spider": {"target_runs": spiders,
                       "urls": list(dict.fromkeys(url for row in spiders for url in row.get("urls", [])))},
            "checklist": checklist_result,
            "logs": logs[-2000:],
            "attack_graph": graph,
            "methodology": self.results.get("methodology") or methodology.recommend(),
            "subagents": list(subagents.values()),
            "agent_events": list(self.events),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            if not self._finished:
                self._refresh_live({})
            active = [e for e in self.engines.values() if e.status in ("running", "awaiting_approval")]
            status = self.status if self._finished else (
                "awaiting_approval" if any(e.status == "awaiting_approval" for e in active) else
                "paused" if self._paused else "running" if self.engines else self.status
            )
            worker_snaps = [e.snapshot() for e in self.engines.values()]
            events = sorted([ev for snap in worker_snaps for ev in snap.get("events", [])],
                            key=lambda ev: ev.get("ts", ""))[-500:]
            usage = {"prompt_tokens": 0, "completion_tokens": 0,
                     "total_tokens": 0, "estimated_cost_usd": 0.0}
            for engine in self.engines.values():
                for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    usage[key] += int((engine.memory.token_usage or {}).get(key, 0) or 0)
                usage["estimated_cost_usd"] += float(
                    (engine.memory.token_usage or {}).get("estimated_cost_usd", 0) or 0
                )
            subagent_usage = SUBAGENT_MANAGER.usage_for_scan(self.scan_id)
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                usage[key] += int(subagent_usage.get(key, 0) or 0)
            usage["estimated_cost_usd"] = round(
                usage["estimated_cost_usd"] + float(subagent_usage.get("estimated_cost_usd", 0) or 0), 6
            )
            return {
                "scan_id": self.scan_id,
                "assessment_id": None,
                "project_id": self.project_id,
                "status": status,
                "state": self.agent_state if self._finished else status,
                "phase": self.phase,
                "profile": self.engine_options.get("profile", "active_controlled"),
                "progress": self.progress,
                "steps": [], "log": self.results.get("logs", []), "events": events,
                "plan": {
                    "targets": [s.get("plan", {}) for s in worker_snaps],
                    "selected_tools": list(dict.fromkeys(
                        tool for snap in worker_snaps
                        for tool in (snap.get("plan") or {}).get("selected_tools", [])
                    )),
                    "planner_source": "per-target",
                },
                "completed_phases": list(dict.fromkeys(
                    phase for snap in worker_snaps for phase in snap.get("completed_phases", [])
                )),
                "pending_tasks": [task for snap in worker_snaps for task in snap.get("pending_tasks", [])],
                "graph": self.results.get("attack_graph", {"nodes": [], "edges": [], "summary": {}}),
                "candidates": self.results.get("candidates", []),
                "false_positives": [], "pending_approval": next(
                    (s.get("pending_approval") for s in worker_snaps if s.get("pending_approval")), {}),
                "ai_usage": usage,
                "model_metadata": {}, "traffic_count": sum(s.get("traffic_count", 0) for s in worker_snaps),
                "subagents": self.results.get("subagents", []),
                "results": self.results,
                "target_status": [dict(v) for v in self.target_status.values()],
            }

    def pause(self) -> None:
        self._paused = True
        for engine in list(self.engines.values()):
            engine.pause()

    def resume(self) -> None:
        self._paused = False
        for engine in list(self.engines.values()):
            if engine.status == "paused":
                engine.resume()

    def stop(self) -> None:
        self._cancel.set()
        for engine in list(self.engines.values()):
            engine.stop()

    def approve(self, approved: bool = True) -> None:
        for engine in list(self.engines.values()):
            if engine.status == "awaiting_approval":
                engine.approve(approved)

    def update_candidate_state(self, candidate_id: str, new_state: str, note: str = "") -> dict | None:
        for engine in list(self.engines.values()):
            updated = engine.update_candidate_state(candidate_id, new_state, note)
            if updated:
                self._refresh_live({})
                return updated
        return None
