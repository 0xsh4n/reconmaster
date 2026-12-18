"""Coordinate independent, bounded autonomous DAST workers for one assessment."""

from __future__ import annotations

import heapq
import threading
import secrets
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from typing import Any, Callable

from . import methodology, store
from . import tools as toolbox
from . import findings_store
from .autonomous_engine import (AutonomousEngine, OperatorControls, ScopeGuard,
                                capability_catalogue, phase_catalogue)
from .coverage_ledger import CoverageLedger
from .subagents import MANAGER as SUBAGENT_MANAGER
from .utils import Target, parse_target
from . import validation as validation_mod


MAX_TARGET_WORKERS = 3
# Hard cap on how many hosts one assessment will expand to as it discovers
# in-scope subdomains, so a wildcard-heavy program cannot fan out unbounded.
MAX_TOTAL_TARGETS = 25
# After this many worker errors under one registered domain, stop promoting
# further discovered hosts from it — a domain that is down, firewalling us, or
# otherwise failing is not worth spending the remaining target budget on.
CIRCUIT_BREAKER_ERRORS = 3
# Seed targets (the operator's explicit scope) outrank any discovered host so
# they are always assessed first, whatever a discovered host scores.
_SEED_BONUS = 1000

# Subdomain labels that tend to front higher-value attack surface. Discovered
# hosts carrying them are scheduled ahead of generic ones, so when the target
# cap or an early stop limits how many hosts get assessed, the budget is spent
# on the most promising hosts first. Not a vuln signal — purely scheduling order.
_PROMISE_LABELS: dict[str, int] = {
    # high signal: admin surfaces, internal/infra, source control, data stores
    "admin": 10, "administrator": 10, "internal": 10, "intranet": 10, "vpn": 10,
    "git": 10, "gitlab": 9, "bitbucket": 9, "jenkins": 10, "phpmyadmin": 10,
    "vault": 9, "backup": 9, "staging": 9, "stage": 9, "db": 8, "database": 8,
    "sql": 8, "mysql": 8, "postgres": 8, "mongo": 8, "redis": 8, "api": 8,
    "jira": 8, "confluence": 8, "grafana": 8, "kibana": 8, "console": 8,
    "dev": 8, "develop": 8, "development": 8, "payment": 8, "pay": 7, "billing": 7,
    # moderate signal: auth, dashboards, non-prod, legacy, file transfer
    "dashboard": 7, "portal": 7, "auth": 7, "sso": 7, "oauth": 7, "login": 7,
    "secure": 6, "corp": 6, "preprod": 6, "legacy": 6, "old": 6, "test": 5,
    "qa": 5, "uat": 5, "beta": 5, "sandbox": 5, "webmail": 5, "ftp": 5, "ssh": 5,
    "upload": 5, "files": 4, "mail": 4, "account": 5, "user": 4, "status": 3,
}


def _promise_score(target: Target) -> int:
    """Heuristic scheduling score for a target, from its subdomain labels."""
    sub = (getattr(target, "subdomain", "") or "") or (getattr(target, "value", "") or "")
    labels = [p for chunk in sub.lower().replace("_", "-").split(".")
              for p in chunk.split("-") if p]
    return sum(_PROMISE_LABELS.get(lab, 0) for lab in labels)


class AutonomousCoordinator:
    """One durable assessment composed of isolated per-target engines."""

    def __init__(self, targets: list[Target], *, scan_id: int, project_id: int,
                 engine_options: dict[str, Any], max_workers: int = MAX_TARGET_WORKERS,
                 max_total_targets: int = MAX_TOTAL_TARGETS,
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
        self.max_workers = max(1, min(int(max_workers), MAX_TARGET_WORKERS))
        self.max_total_targets = max(len(self.targets), int(max_total_targets or MAX_TOTAL_TARGETS))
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
        # Shared operator run-control: one instance governs every worker engine,
        # so disabling a capability or skipping a phase applies across all targets.
        self.controls = OperatorControls()
        # Dynamic, scope-checked work queue: discovered in-scope hosts are
        # promoted to their own workers (deduped via _seen). _pending is a
        # priority heap of (-score, seq, Target) so the most promising hosts are
        # assessed first; _pq_seq keeps insertion order stable within a score.
        self._seen: set[str] = {t.value for t in self.targets}
        self._pending: list[tuple[int, int, Target]] = []
        self._pq_seq = 0
        # Circuit breaker: worker-error tally per registered domain, and the set
        # of domains that have tripped (no more discovered hosts promoted from them).
        self._domain_errors: dict[str, int] = {}
        self._tripped_domains: set[str] = set()
        self.ledger = CoverageLedger()
        for t in self.targets:
            self.ledger.add_host(t.value, source="seed", state="queued",
                                 score=_SEED_BONUS + _promise_score(t))
        self.results: dict[str, Any] = {
            "assessment_mode": "autonomous",
            "targets": [t.value for t in self.targets],
            "target_runs": [],
            "candidates": [],
            "assessment": {"findings": [], "counts": {}, "total": 0},
        }

    # -- scheduling helpers ------------------------------------------------- #
    @staticmethod
    def _domain_of(target: Target) -> str:
        return (getattr(target, "registered_domain", "") or target.value or "").lower()

    def _push_pending(self, target: Target, score: int) -> None:
        """Queue a target for a worker, highest score first. Lock held by caller."""
        self._pq_seq += 1
        heapq.heappush(self._pending, (-int(score), self._pq_seq, target))

    def _note_worker_error(self, target: Target) -> None:
        """Tally a worker failure; trip the breaker for its domain past threshold.

        Lock held by caller.
        """
        dom = self._domain_of(target)
        if not dom:
            return
        self._domain_errors[dom] = self._domain_errors.get(dom, 0) + 1
        if (self._domain_errors[dom] >= CIRCUIT_BREAKER_ERRORS
                and dom not in self._tripped_domains):
            self._trip_domain(dom)

    def _trip_domain(self, dom: str) -> None:
        """Stop assessing a repeatedly-failing domain. Lock held by caller.

        Drains any of its still-queued hosts from the work queue and records why,
        so the ledger shows they were skipped by the circuit breaker rather than
        silently dropped. Hosts already running are left to finish.
        """
        self._tripped_domains.add(dom)
        reason = f"circuit breaker: {CIRCUIT_BREAKER_ERRORS}+ worker errors on {dom}"
        kept: list[tuple[int, int, Target]] = []
        for item in self._pending:
            t = item[2]
            if self._domain_of(t) == dom:
                self.target_status[t.value].update(
                    status="skipped", phase="skipped", progress=reason)
                self.ledger.set_host_state(t.value, "skipped", reason=reason)
            else:
                kept.append(item)
        heapq.heapify(kept)
        self._pending = kept

    @staticmethod
    def _install_backoff(engine: AutonomousEngine) -> None:
        """Make a worker's HTTP session back off on rate limits (429/503).

        Honors the server's ``Retry-After`` header and retries only idempotent
        methods, so rate-limited recon slows down instead of hammering the host,
        without replaying POST-based probes. Read timeouts are *not* retried, so
        time-based blind checks keep their timing semantics.
        """
        try:
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry
            retry = Retry(total=2, connect=1, read=0, status=2,
                          status_forcelist=(429, 503), backoff_factor=0.8,
                          respect_retry_after_header=True, raise_on_status=False)
            adapter = HTTPAdapter(max_retries=retry)
            sess = engine.executor.session
            sess.mount("http://", adapter)
            sess.mount("https://", adapter)
        except Exception:
            pass  # backoff is best-effort; never block a worker from starting

    def _run_target(self, target: Target) -> dict[str, Any]:
        key = target.value
        with self._lock:
            if self._cancel.is_set():
                self.target_status[key].update(status="stopped", phase="cancelled", progress="Cancelled before start")
                self.ledger.set_host_state(key, "skipped", reason="cancelled before start")
                return {}
            self.target_status[key].update(status="running", phase="starting", progress="Starting target worker")
            self.ledger.set_host_state(key, "running")
            engine = AutonomousEngine(target, project_id=self.project_id, scan_id=self.scan_id,
                                      persist_scan=False,
                                      reconcile_findings=False,
                                      controls=self.controls,
                                      **self.engine_options)
            self.engines[key] = engine
            proxy_url = self.proxy_state.get("proxy_url")
            if proxy_url:
                engine.executor.session.proxies.update({"http": proxy_url, "https": proxy_url})
            self._install_backoff(engine)
            if self._paused:
                engine.pause()
        try:
            result = engine.run(cancel=self._cancel.is_set)
            status = engine.status
            findings = (result.get("assessment") or {}).get("findings") or []
            ledger_state = "tested" if status == "done" else (
                "skipped" if status in ("stopped", "cancelled") else "error")
            with self._lock:
                self.target_status[key].update(status=status, phase=engine.phase.value,
                                               progress=engine.progress,
                                               assessment_id=engine.assessment_id)
                self.ledger.set_host_state(key, ledger_state,
                                           reason="" if status == "done" else status,
                                           assessment_id=engine.assessment_id,
                                           finding_count=len(findings))
                self.ledger.record_checks(key, engine.memory.completed_tests,
                                          engine.memory.skipped_reasons)
                if ledger_state == "error":
                    self._note_worker_error(target)
            return result
        except Exception as exc:  # keep one target failure from suppressing siblings
            with self._lock:
                self.target_status[key].update(status="error", phase="worker_error",
                                               progress=str(exc)[:240])
                self.ledger.set_host_state(key, "error", reason=str(exc)[:240])
                self._note_worker_error(target)
            return {"target": key, "error": str(exc)[:240], "assessment_mode": "autonomous"}

    def _expand_from(self, target: Target, result: dict[str, Any]) -> list[Target]:
        """Harvest in-scope hosts a finished worker discovered and enqueue them."""
        engine = self.engines.get(target.value)
        hosts: list[str] = []
        if engine is not None:
            hosts = list((engine.memory.discovered_assets or {}).get("subdomains") or [])
        if not hosts:
            hosts = list((result.get("subdomains") or {}).get("subdomains") or [])
        return self._enqueue_discovered(hosts, source=target.value)

    def _enqueue_discovered(self, hosts: list[str], source: str) -> list[Target]:
        """Add new, deduplicated, in-scope hosts as their own queued workers.

        Every host is recorded in the coverage ledger whether it is accepted or
        turned away, with the reason (duplicate, out of scope, invalid, or the
        total-target cap), so the final report shows what was left uncovered and
        why. Must be called with no lock held (it takes ``self._lock``).
        """
        added: list[Target] = []
        with self._lock:
            for raw in hosts or []:
                key = (raw or "").strip().lower().rstrip(".")
                if not key or key in self._seen:
                    continue
                t = parse_target(key)
                if not t.ok or t.kind == "invalid" or not t.value:
                    self._seen.add(key)
                    self.ledger.add_host(key, source=source, state="skipped",
                                         reason="not a valid host")
                    continue
                if t.value in self._seen:
                    continue
                allowed, why = self.scope.is_host_in_scope(t.value)
                if not allowed:
                    self._seen.add(t.value)
                    self.ledger.add_host(t.value, source=source, state="blocked",
                                         reason=f"out of scope: {why}")
                    continue
                dom = self._domain_of(t)
                if dom in self._tripped_domains:
                    self._seen.add(t.value)
                    self.ledger.add_host(
                        t.value, source=source, state="skipped",
                        reason=f"circuit breaker: {CIRCUIT_BREAKER_ERRORS}+ worker errors on {dom}")
                    continue
                if len(self.targets) >= self.max_total_targets:
                    self._seen.add(t.value)
                    self.ledger.add_host(t.value, source=source, state="skipped",
                                         reason=f"target cap ({self.max_total_targets}) reached")
                    continue
                score = _promise_score(t)
                self._seen.add(t.value)
                self.targets.append(t)
                self._push_pending(t, score)
                self.target_status[t.value] = {
                    "target": t.value, "kind": t.kind, "status": "queued",
                    "phase": "queued", "progress": f"Queued (discovered from {source})",
                }
                self.ledger.add_host(t.value, source=source, state="queued", score=score)
                added.append(t)
        return added

    def run(self, cancel: Callable[[], bool] = lambda: False) -> dict[str, Any]:
        self.status = "running"
        self.agent_state = "running"
        outcomes: dict[str, dict[str, Any]] = {}
        try:
            self._start_proxy()
            with self._lock:
                for t in self.targets:
                    self._push_pending(t, _SEED_BONUS + _promise_score(t))
            with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="dast-target") as pool:
                inflight: dict[Any, Target] = {}

                def _fill() -> None:
                    while True:
                        with self._lock:
                            if self._cancel.is_set() or not self._pending \
                                    or len(inflight) >= self.max_workers:
                                break
                            nxt = heapq.heappop(self._pending)[2]
                        inflight[pool.submit(self._run_target, nxt)] = nxt

                _fill()
                while inflight:
                    done, _ = wait(list(inflight), return_when=FIRST_COMPLETED)
                    for future in done:
                        target = inflight.pop(future)
                        try:
                            outcomes[target.value] = future.result()
                        except Exception as exc:
                            outcomes[target.value] = {"target": target.value, "error": str(exc)[:240]}
                        if cancel():
                            self._cancel.set()
                        # Promote newly discovered in-scope hosts to their own workers.
                        if not self._cancel.is_set():
                            self._expand_from(target, outcomes.get(target.value) or {})
                        self._refresh_live(outcomes)
                    _fill()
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
                "validation": validation_mod.summarize_validation(finding_rows),
            },
            "traffic": traffic[-500:],
            "tool_runs": tool_runs[-1000:],
            "tools": tool_outputs,
            "spider": {"target_runs": spiders,
                       "urls": list(dict.fromkeys(url for row in spiders for url in row.get("urls", [])))},
            "auth_crawl": self._auth_crawl_summary(spiders),
            "checklist": checklist_result,
            "logs": logs[-2000:],
            "attack_graph": graph,
            "coverage": self.ledger.to_dict(),
            "methodology": self.results.get("methodology") or methodology.recommend(),
            "subagents": list(subagents.values()),
            "agent_events": list(self.events),
        }

    def _auth_crawl_summary(self, spiders: list[dict]) -> dict[str, Any]:
        """Aggregate per-target authenticated-crawl results for the dashboard.

        Identities are deduped across targets by (name, role); an identity counts
        as authenticated if it authenticated on any target. Carries no secrets."""
        configured = len(getattr(self.scope, "test_identities", None) or [])
        runs = [s.get("auth_crawl") for s in spiders if isinstance(s.get("auth_crawl"), dict)]
        idents: dict[tuple, dict] = {}
        for r in runs:
            for ident in (r.get("identities") or []):
                key = (ident.get("name"), ident.get("role"))
                prev = idents.get(key)
                if prev is None or (ident.get("authenticated") and not prev.get("authenticated")):
                    idents[key] = {
                        "name": ident.get("name"), "role": ident.get("role"),
                        "methods": ident.get("methods") or [],
                        "authenticated": bool(ident.get("authenticated")),
                        "verify_note": ident.get("verify_note"),
                    }
        return {
            "configured": configured,
            "ran": any(r.get("ran") for r in runs),
            "authenticated": sum(1 for v in idents.values() if v.get("authenticated")),
            "pages_behind_auth": sum(int(r.get("pages_behind_auth") or 0) for r in runs),
            "new_urls": sum(int(r.get("new_url_count") or 0) for r in runs),
            "playwright_available": any(r.get("playwright_available") for r in runs),
            "identities": list(idents.values()),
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
                     "total_tokens": 0, "estimated_cost_usd": 0.0, "calls": 0}
            for engine in self.engines.values():
                tu = engine.memory.token_usage or {}
                for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    usage[key] += int(tu.get(key, 0) or 0)
                usage["estimated_cost_usd"] += float(tu.get("estimated_cost_usd", 0) or 0)
                usage["calls"] += int(tu.get("calls", 0) or 0)
            subagent_usage = SUBAGENT_MANAGER.usage_for_scan(self.scan_id)
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                usage[key] += int(subagent_usage.get(key, 0) or 0)
            usage["calls"] += int(subagent_usage.get("calls", 0) or 0)
            usage["subagent_tokens"] = int(subagent_usage.get("total_tokens", 0) or 0)
            usage["subagent_cost_usd"] = round(float(subagent_usage.get("estimated_cost_usd", 0) or 0), 6)
            usage["estimated_cost_usd"] = round(
                usage["estimated_cost_usd"] + float(subagent_usage.get("estimated_cost_usd", 0) or 0), 6
            )
            _first = next(iter(self.engines.values()), None)
            if _first is not None:
                usage["provider"] = getattr(_first, "ai_provider", None)
                usage["model"] = getattr(_first, "ai_model", None)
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
                "control": {
                    **self.controls.to_dict(),
                    "phases": phase_catalogue(),
                    "capabilities": capability_catalogue(),
                    "current_phase": self.phase,
                },
                "subagents": self.results.get("subagents", []),
                "coverage": self.ledger.to_dict(),
                "auth_crawl": self.results.get("auth_crawl", {}),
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

    # --------------------------------------------------------- Operator control
    def disable_capability(self, name: str) -> bool:
        ok = self.controls.disable_cap(name)
        for engine in list(self.engines.values()):
            try:
                engine.disable_capability(name)
            except Exception:
                pass
        return ok

    def enable_capability(self, name: str) -> None:
        self.controls.enable_cap(name)
        for engine in list(self.engines.values()):
            try:
                engine.enable_capability(name)
            except Exception:
                pass

    def skip_phase_request(self, name: str) -> bool:
        ok = self.controls.skip_phase(name)
        for engine in list(self.engines.values()):
            try:
                engine.skip_phase_request(name)
            except Exception:
                pass
        return ok

    def unskip_phase_request(self, name: str) -> None:
        self.controls.unskip_phase(name)
        for engine in list(self.engines.values()):
            try:
                engine.unskip_phase_request(name)
            except Exception:
                pass

    def skip_current_step(self) -> None:
        self.controls.request_skip_current()
        for engine in list(self.engines.values()):
            try:
                engine.skip_current_step()
            except Exception:
                pass

    def update_candidate_state(self, candidate_id: str, new_state: str, note: str = "") -> dict | None:
        for engine in list(self.engines.values()):
            updated = engine.update_candidate_state(candidate_id, new_state, note)
            if updated:
                self._refresh_live({})
                return updated
        return None
