"""Coverage ledger for autonomous assessments.

Records, for every host the coordinator knows about and every check an engine
runs, whether it was *tested*, *skipped*, *blocked* or *failed* — and why. This
turns "the scan finished" into "here is exactly what the scan covered, and where
it still has gaps".

Two levels are tracked:

* **Hosts** — every seed target plus every host discovered mid-run. Each host
  carries a state (``queued`` / ``running`` / ``tested`` / ``skipped`` /
  ``blocked`` / ``error``), the host it was discovered from, and a short reason
  (e.g. ``"out of scope: third-party host"`` or ``"target cap (25) reached"``).
* **Checks** — per host, how many validation/tool checks actually ran versus
  were skipped, with the skipped checks and their reasons surfaced verbatim from
  the engine's own memory (``completed_tests`` + ``skipped_reasons``).

The ledger is thread-safe: the coordinator mutates it from its scheduler thread
while the Flask status poller reads :meth:`to_dict` from another.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Any


HOST_STATES = ("queued", "running", "tested", "skipped", "blocked", "error")

# States that mean "we deliberately did not assess this host" vs "we did".
_TESTED = "tested"
_NOT_ASSESSED = ("skipped", "blocked")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _norm(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


class CoverageLedger:
    """Thread-safe record of host- and check-level assessment coverage."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._hosts: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []

    # -- hosts ------------------------------------------------------------- #
    def add_host(self, host: str, *, source: str = "seed",
                 state: str = "queued", reason: str = "",
                 score: int = 0) -> dict[str, Any] | None:
        """Register a host. Returns its entry, or ``None`` if already present.

        A host already in the ledger is never silently overwritten — the first
        decision (e.g. a seed, or the first worker that discovered it) wins, so
        later duplicate sightings do not reset a host that is already running.
        """
        key = _norm(host)
        if not key:
            return None
        with self._lock:
            if key in self._hosts:
                return None
            entry = {
                "host": key,
                "source": source,
                "state": state if state in HOST_STATES else "queued",
                "reason": reason,
                "score": int(score),   # scheduling promise (higher = assessed sooner)
                "assessment_id": None,
                "finding_count": 0,
                "checks_run": 0,
                "checks_skipped": 0,
                "skipped_checks": [],   # [{"check": key, "reason": str}]
                "added": _now(),
                "started": "",
                "finished": "",
            }
            self._hosts[key] = entry
            self._order.append(key)
            return entry

    def set_host_state(self, host: str, state: str, *, reason: str = "",
                       assessment_id: int | None = None,
                       finding_count: int | None = None) -> None:
        key = _norm(host)
        with self._lock:
            entry = self._hosts.get(key)
            if entry is None:
                entry = self.add_host(host, state=state, reason=reason)
                if entry is None:
                    return
            if state in HOST_STATES:
                entry["state"] = state
            if reason:
                entry["reason"] = reason
            if assessment_id is not None:
                entry["assessment_id"] = assessment_id
            if finding_count is not None:
                entry["finding_count"] = int(finding_count)
            if state == "running" and not entry["started"]:
                entry["started"] = _now()
            if state in (_TESTED, "error") + _NOT_ASSESSED and not entry["finished"]:
                entry["finished"] = _now()

    def has_host(self, host: str) -> bool:
        with self._lock:
            return _norm(host) in self._hosts

    # -- checks ------------------------------------------------------------ #
    def record_checks(self, host: str, completed_tests: dict[str, Any] | None,
                      skipped_reasons: dict[str, str] | None) -> None:
        """Fold one engine's per-check memory into the host's coverage row.

        ``completed_tests`` maps a check key to ``{"status": "done"|"skipped"|
        ...}``; ``skipped_reasons`` maps a check key to the human reason it was
        skipped (e.g. intrusive SQLi skipped in active_controlled mode).
        """
        key = _norm(host)
        completed_tests = completed_tests or {}
        skipped_reasons = skipped_reasons or {}
        run = 0
        skipped: list[dict[str, str]] = []
        for check_key, rec in completed_tests.items():
            status = (rec or {}).get("status", "")
            if status == "skipped":
                skipped.append({
                    "check": check_key,
                    "reason": skipped_reasons.get(check_key)
                    or (rec or {}).get("summary") or "skipped",
                })
            else:
                run += 1
        # Reasons recorded without a matching completed_tests row still count.
        for check_key, reason in skipped_reasons.items():
            if check_key not in completed_tests:
                skipped.append({"check": check_key, "reason": reason or "skipped"})
        with self._lock:
            entry = self._hosts.get(key)
            if entry is None:
                entry = self.add_host(host)
                if entry is None:
                    return
            entry["checks_run"] = run
            entry["checks_skipped"] = len(skipped)
            entry["skipped_checks"] = skipped[:200]

    # -- export ------------------------------------------------------------ #
    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            hosts = [dict(self._hosts[k]) for k in self._order]
        total = len(hosts)
        tested = sum(1 for h in hosts if h["state"] == _TESTED)
        skipped = sum(1 for h in hosts if h["state"] == "skipped")
        blocked = sum(1 for h in hosts if h["state"] == "blocked")
        errored = sum(1 for h in hosts if h["state"] == "error")
        pending = sum(1 for h in hosts if h["state"] in ("queued", "running"))
        checks_run = sum(h["checks_run"] for h in hosts)
        checks_skipped = sum(h["checks_skipped"] for h in hosts)
        # Coverage = hosts actually assessed / hosts we had authority to assess
        # (i.e. excluding ones blocked out of scope, which were never ours).
        assessable = total - blocked
        return {
            "summary": {
                "hosts_total": total,
                "hosts_tested": tested,
                "hosts_skipped": skipped,
                "hosts_blocked": blocked,
                "hosts_error": errored,
                "hosts_pending": pending,
                "checks_run": checks_run,
                "checks_skipped": checks_skipped,
                "host_coverage_pct": round(100 * tested / assessable) if assessable else 0,
            },
            "hosts": hosts,
        }
