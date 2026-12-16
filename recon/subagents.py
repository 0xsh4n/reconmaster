"""Findings-triggered subagents.

When a scan or autonomous assessment records a **new** bug, the engine spawns a
small subagent per finding. Each subagent works one role (verification, impact,
reporting) in a background thread, using the configured AI provider when one is
available and a deterministic checklist otherwise. Results are attached to the
scan as ``results["subagents"]`` and browsable from the Vulns tab.

Design constraints:

  * Bounded: a semaphore limits concurrent workers and each scan spawns at most
    a handful of agents, so a scan with many findings cannot stampede the API.
  * Audit-friendly: every agent keeps its finding fingerprint, evidence, role,
    status, timestamps, tasks and token usage.
  * No secrets: findings already carry redacted evidence; prompts include only
    the finding fields, never raw captured credentials.
  * Persisted: completed briefs are stored in ``instance/subagents.json`` so
    they survive an app restart.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime
from pathlib import Path

from . import ai as ai_mod
from . import findings as findings_mod

_ROOT = Path(__file__).resolve().parent.parent
_STORE = Path(os.environ.get("RECONMASTER_SUBAGENTS") or (_ROOT / "instance" / "subagents.json"))
MAX_AGENTS = 500
MAX_PER_SCAN = 10
CONCURRENCY = 3

ROLE_LABEL = {
    "verifier": "Evidence verifier",
    "impact": "Impact analyst",
    "reporter": "Report writer",
}

ROLE_SYSTEM = {
    "verifier": (
        "You are a careful security verification subagent on an AUTHORIZED "
        "engagement. Given one finding, decide how to reproduce it safely and "
        "what would prove or disprove it. Never suggest destructive actions, "
        "data exfiltration or testing outside the listed endpoint. Return ONLY "
        "compact JSON with keys: summary, confidence (confirmed|high|"
        "needs-validation), steps (array of <=6 concrete safe steps), evidence_to_collect."
    ),
    "impact": (
        "You are a security impact subagent on an AUTHORIZED engagement. Given "
        "one finding, explain realistic business/technical impact and a CVSS "
        "severity hint. Be conservative and never invent exploitability. Return "
        "ONLY compact JSON with keys: summary, impact, severity (critical|high|"
        "medium|low|info), cvss_hint (string), remediation."
    ),
    "reporter": (
        "You are a bug-bounty report writer. Given one finding, draft a concise "
        "report. Do not include filler or invented evidence. Return ONLY compact "
        "JSON with keys: title, summary, steps (array), impact, remediation, "
        "references (array)."
    ),
}

_CATEGORY_STEPS = {
    "SQL injection": [
        "Re-send the original request unchanged and record the baseline response.",
        "Send a single benign quote (') in the suspected parameter.",
        "Compare status, length and error text; do not dump data.",
        "Escalate only after a reproducible boolean/error difference.",
    ],
    "Cross-site scripting": [
        "Re-send the request with a harmless marker string (e.g. btx123) in the parameter.",
        "Check whether the marker is reflected unencoded in an executable context.",
        "Use a benign alert/console marker only in an authorized browser session.",
        "Capture the exact request, response snippet and rendering context.",
    ],
    "Exposed secret": [
        "Identify the owning service from the key format and URL.",
        "Confirm the key is client-visible without using it against the provider.",
        "Check whether the key is public-by-design or a real credential.",
        "Recommend immediate rotation if it is a live credential.",
    ],
    "Sensitive file": [
        "Fetch the file without cookies or authorization headers.",
        "Confirm the response body matches the expected file format.",
        "Check whether the same content is reachable from other paths.",
        "Recommend removal from the web root and credential rotation if applicable.",
    ],
    "CORS misconfiguration": [
        "Send the request with an Origin: https://untrusted.example header.",
        "Check Access-Control-Allow-Origin and Access-Control-Allow-Credentials.",
        "Confirm whether authenticated data is readable cross-origin.",
        "Capture both request and response headers.",
    ],
    "Security headers": [
        "Confirm the response is HTML and served over HTTPS.",
        "Record the missing headers from the captured response.",
        "Check whether a reverse proxy adds them on other routes.",
    ],
    "Information disclosure": [
        "Capture the exact response snippet that discloses the information.",
        "Determine whether it is reachable without authentication.",
        "Map disclosed versions to known issues only when a version is clear.",
    ],
    "Cookie security": [
        "Capture the Set-Cookie header and cookie name.",
        "Confirm the cookie carries session state.",
        "Check Secure, HttpOnly and SameSite attributes.",
    ],
    "Authentication surface": [
        "Record the login endpoint, method and response codes.",
        "Check for lockout, rate limiting and MFA without attempting brute force.",
        "Review session cookie attributes and logout invalidation.",
    ],
}

_GENERIC_STEPS = [
    "Capture the original request and response as evidence.",
    "Reproduce once under the same conditions.",
    "Confirm the affected asset is inside the authorized scope.",
    "Document impact, prerequisites and a safe validation method.",
]

_GENERIC_REMEDIATION = {
    "SQL injection": "Use parameterised queries and never concatenate user input into SQL.",
    "Cross-site scripting": "Context-aware output encoding; apply a restrictive CSP.",
    "Exposed secret": "Remove secrets from client code, rotate them and use short-lived tokens.",
    "Sensitive file": "Remove sensitive files from web-accessible directories and add access controls.",
    "CORS misconfiguration": "Use an explicit origin allow-list and never combine wildcard with credentials.",
    "Security headers": "Add CSP, HSTS, X-Content-Type-Options, X-Frame-Options and Referrer-Policy.",
    "Cookie security": "Set Secure, HttpOnly and SameSite on session cookies.",
    "Information disclosure": "Disable verbose errors and product/version banners in production.",
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _elapsed(started: str, finished: str = "") -> int:
    """Whole seconds between two ``%Y-%m-%d %H:%M:%S`` stamps (0 on parse error)."""
    try:
        a = datetime.strptime(started, "%Y-%m-%d %H:%M:%S")
        b = datetime.strptime(finished, "%Y-%m-%d %H:%M:%S") if finished else datetime.now()
        return max(0, int((b - a).total_seconds()))
    except Exception:
        return 0


def _empty_usage() -> dict:
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "estimated_cost_usd": 0.0}


def _add_usage(total: dict, usage: dict | None) -> None:
    if not usage:
        return
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        total[key] = int(total.get(key) or 0) + int(usage.get(key) or 0)
    if usage.get("estimated_cost_usd") is not None:
        total["estimated_cost_usd"] = round(
            float(total.get("estimated_cost_usd") or 0.0)
            + float(usage.get("estimated_cost_usd") or 0.0), 6)


def _safe_endpoint(value: str) -> str:
    value = (value or "").strip()
    return value if value.startswith(("http://", "https://")) else value


class SubagentManager:
    def __init__(self, path: Path | None = None, concurrency: int = CONCURRENCY):
        self.path = Path(path) if path else _STORE
        self._lock = threading.RLock()
        self._agents: dict[str, dict] = {}
        self._sem = threading.Semaphore(max(1, int(concurrency)))
        self._load()

    # ------------------------------------------------------------- persistence
    def _load(self) -> None:
        try:
            if self.path.exists():
                rows = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(rows, list):
                    for row in rows[-MAX_AGENTS:]:
                        if isinstance(row, dict) and row.get("id"):
                            self._agents[row["id"]] = row
        except Exception:
            self._agents = {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            rows = self.list(limit=MAX_AGENTS)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(rows, indent=1, default=str), encoding="utf-8")
            tmp.replace(self.path)
        except Exception:
            pass

    # ---------------------------------------------------------------- queries
    def get(self, agent_id: str) -> dict | None:
        with self._lock:
            row = self._agents.get(agent_id)
            return dict(row) if row else None

    def list(self, *, project_id: int | None = None, scan_id: int | None = None,
             limit: int = 100) -> list[dict]:
        with self._lock:
            rows = list(self._agents.values())
        if project_id is not None:
            rows = [r for r in rows if r.get("project_id") == project_id]
        if scan_id is not None:
            rows = [r for r in rows if r.get("scan_id") == scan_id]
        rows.sort(key=lambda r: r.get("created") or "", reverse=True)
        out = [dict(r) for r in rows[:max(1, min(MAX_AGENTS, int(limit)))]]
        for row in out:
            row["elapsed"] = _elapsed(row.get("started") or row.get("created") or "",
                                      row.get("finished") or "")
        return out

    def usage_for_scan(self, scan_id: int | None) -> dict:
        total = _empty_usage()
        if scan_id is None:
            return total
        for row in self.list(scan_id=scan_id, limit=MAX_AGENTS):
            _add_usage(total, row.get("usage"))
        return total

    def clear(self, *, scan_id: int | None = None) -> int:
        with self._lock:
            if scan_id is None:
                n = len(self._agents)
                self._agents.clear()
            else:
                ids = [k for k, v in self._agents.items() if v.get("scan_id") == scan_id]
                for k in ids:
                    self._agents.pop(k, None)
                n = len(ids)
        self._save()
        return n

    # ---------------------------------------------------------------- spawn
    def spawn_for_findings(
        self,
        findings: list[dict],
        *,
        project_id: int = 0,
        scan_id: int | None = None,
        target: str = "",
        ai_cfg: dict | None = None,
        max_agents: int = MAX_PER_SCAN,
    ) -> list[dict]:
        """Spawn subagents for findings whose history status is ``new``.

        Returns the new agent records (queued). Safe to call from a scan thread;
        work happens on daemon threads and never raises into the scan.
        """
        candidates = [f for f in (findings or [])
                      if isinstance(f, dict) and f.get("status") == "new"][:max_agents]
        created: list[dict] = []
        with self._lock:
            existing = {(a.get("scan_id"), a.get("fingerprint"), a.get("role"))
                        for a in self._agents.values()}
        for finding in candidates:
            roles = ["verifier"]
            if finding.get("severity") in ("critical", "high"):
                roles.append("reporter")
            for role in roles:
                if len(created) >= max_agents:
                    break
                if (scan_id, finding.get("fingerprint"), role) in existing:
                    continue
                agent = {
                    "id": "sa-" + uuid.uuid4().hex[:10],
                    "role": role,
                    "role_label": ROLE_LABEL.get(role, role),
                    "status": "queued",
                    "title": finding.get("title") or finding.get("category") or "Finding",
                    "category": finding.get("category") or "",
                    "severity": finding.get("severity") or "info",
                    "confidence": finding.get("confidence") or "needs-validation",
                    "activity": "Queued — waiting for a worker slot",
                    "progress": 0,
                    "events": [],
                    "fingerprint": finding.get("fingerprint") or "",
                    "asset": finding.get("asset") or target,
                    "endpoint": _safe_endpoint(finding.get("endpoint") or ""),
                    "evidence": (finding.get("evidence") or "")[:1000],
                    "project_id": project_id,
                    "scan_id": scan_id,
                    "target": target,
                    "created": _now(),
                    "started": "",
                    "finished": "",
                    "summary": "",
                    "steps": [],
                    "impact": "",
                    "remediation": finding.get("remediation") or _GENERIC_REMEDIATION.get(
                        finding.get("category") or "", ""),
                    "report": "",
                    "references": finding.get("references") or [],
                    "ai_used": False,
                    "usage": _empty_usage(),
                    "error": "",
                }
                with self._lock:
                    self._agents[agent["id"]] = agent
                    created.append(dict(agent))
                threading.Thread(
                    target=self._work, args=(agent["id"], dict(finding), dict(ai_cfg or {}), role),
                    name=f"subagent-{role}-{agent['id'][:6]}", daemon=True,
                ).start()
        if created:
            self._save()
        return created

    # ---------------------------------------------------------------- worker
    def _update(self, agent_id: str, **fields) -> None:
        with self._lock:
            row = self._agents.get(agent_id)
            if not row:
                return
            row.update(fields)

    def _step(self, agent_id: str, message: str, progress: int | None = None) -> None:
        """Record what the agent is doing right now for the live UI."""
        with self._lock:
            row = self._agents.get(agent_id)
            if not row:
                return
            row["activity"] = message[:240]
            if progress is not None:
                row["progress"] = max(0, min(100, int(progress)))
            events = row.setdefault("events", [])
            events.append({"t": _now(), "msg": message[:240], "progress": row.get("progress", 0)})
            row["events"] = events[-30:]

    def _work(self, agent_id: str, finding: dict, ai_cfg: dict, role: str) -> None:
        with self._sem:
            self._update(agent_id, status="running", started=_now())
            self._step(agent_id, "Worker slot acquired", 10)
            try:
                out = self._analyse(finding, ai_cfg, role, agent_id=agent_id)
                usage = out.pop("usage", None)
                self._step(agent_id, "Writing the brief", 90)
                self._update(
                    agent_id, status="done", finished=_now(), progress=100,
                    activity="Completed — brief ready",
                    summary=out.get("summary") or "",
                    steps=out.get("steps") or [],
                    impact=out.get("impact") or "",
                    remediation=out.get("remediation") or "",
                    report=out.get("report") or "",
                    references=out.get("references") or [],
                    confidence=out.get("confidence") or finding.get("confidence") or "needs-validation",
                    ai_used=bool(out.pop("ai_used", False)),
                    usage=usage or _empty_usage(),
                )
                with self._lock:
                    row = self._agents.get(agent_id)
                    if row is not None:
                        row.setdefault("events", []).append(
                            {"t": _now(), "msg": "Completed — brief ready", "progress": 100})
            except Exception as exc:  # noqa: BLE001 - a subagent must never break a scan
                self._update(agent_id, status="error", finished=_now(),
                             activity="Failed — see error",
                             error=f"{type(exc).__name__}: {exc}"[:300])
            finally:
                self._save()

    def _agent_row(self, agent_id: str) -> dict:
        with self._lock:
            return dict(self._agents.get(agent_id) or {})

    def _analyse(self, finding: dict, ai_cfg: dict, role: str = "verifier",
                 agent_id: str = "") -> dict:
        self._step(agent_id, "Reading the finding evidence", 20)
        payload = {
            "role": role,
            "finding": {
                "title": finding.get("title"),
                "category": finding.get("category"),
                "severity": finding.get("severity"),
                "confidence": finding.get("confidence"),
                "asset": finding.get("asset"),
                "endpoint": finding.get("endpoint"),
                "evidence": (finding.get("evidence") or "")[:900],
                "description": (finding.get("description") or "")[:900],
                "remediation": finding.get("remediation"),
            },
        }
        provider = ai_cfg.get("provider") or ai_cfg.get("ai_provider") or ""
        if provider and (not (ai_mod.PROVIDERS.get(provider) or {}).get("needs_key", True)
                         or ai_cfg.get("api_key") or ai_cfg.get("ai_key")):
            model = ai_cfg.get("model") or ai_cfg.get("ai_model") or "default"
            self._step(agent_id, f"Asking {provider} / {model} to review the finding", 45)
            res = ai_mod.structured_chat(
                ROLE_SYSTEM.get(role, ROLE_SYSTEM["verifier"]),
                payload, role="analysis", provider=provider,
                model=ai_cfg.get("model") or ai_cfg.get("ai_model"),
                api_key=ai_cfg.get("api_key") or ai_cfg.get("ai_key"),
                base_url=ai_cfg.get("base_url") or ai_cfg.get("ai_base_url"),
                verify_tls=ai_cfg.get("verify_tls", True),
                timeout=45.0, max_tokens=700,
            )
            data = res.get("data") if isinstance(res.get("data"), dict) else None
            self._step(agent_id, "Parsing the model response" if data else
                       f"Model unavailable — using deterministic checks ({str(res.get('error') or '')[:80]})", 70)
            if data:
                out = {
                    "summary": str(data.get("summary") or data.get("title") or "")[:1500],
                    "steps": [str(x)[:300] for x in (data.get("steps") or []) if x][:8],
                    "impact": str(data.get("impact") or "")[:1200],
                    "remediation": str(data.get("remediation") or "")[:1200],
                    "report": str(data.get("report") or "")[:2000],
                    "references": [str(x)[:300] for x in (data.get("references") or []) if x][:8],
                    "confidence": str(data.get("confidence") or "")[:40],
                    "usage": res.get("usage"),
                    "ai_used": True,
                }
                if role == "reporter" and not out["report"]:
                    out["report"] = out["summary"]
                return out
        self._step(agent_id, "AI not configured — using the deterministic checklist", 55)
        return self._fallback(finding, role)

    def _fallback(self, finding: dict, role: str) -> dict:
        category = finding.get("category") or "finding"
        endpoint = finding.get("endpoint") or finding.get("asset") or "the affected asset"
        steps = list(_CATEGORY_STEPS.get(category, _GENERIC_STEPS))
        remediation = (finding.get("remediation")
                       or _GENERIC_REMEDIATION.get(category)
                       or "Apply the vendor guidance for this class of issue and re-test.")
        impact = (f"{finding.get('severity', 'info').upper()} severity issue at {endpoint}. "
                  f"{finding.get('evidence') or 'Evidence was captured by the scanner.'}")
        if role == "reporter":
            title = finding.get("title") or category
            report = (
                f"# {title}\n\n"
                f"**Severity:** {finding.get('severity', 'info')}\n\n"
                f"**Asset:** {endpoint}\n\n"
                f"## Summary\n{impact}\n\n"
                "## Steps to reproduce\n" + "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps))
                + f"\n\n## Remediation\n{remediation}\n"
            )
            return {"summary": impact, "steps": steps, "impact": impact,
                    "remediation": remediation, "report": report,
                    "references": finding.get("references") or [], "ai_used": False}
        return {"summary": impact, "steps": steps, "impact": impact,
                "remediation": remediation, "report": "", "ai_used": False}


MANAGER = SubagentManager()
