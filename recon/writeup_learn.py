"""Learn an attack methodology from a pasted blog / Medium / bug-bounty write-up.

The operator pastes the text of a public write-up; an AI pass distills it into a
structured, reusable *methodology* (techniques, attack chain, vuln classes, where
to look) tagged with the kind of target it applies to. Stored playbooks are then
auto-matched to the next target and fed to the planner and the ReAct brain as
grounded context, so the agent tests the next target the same way.

Stored as ``writeup_playbooks.json`` next to the app so learning compounds across
restarts. This is a knowledge layer only: it never executes anything itself and
every action still goes through the scope-checked, operator-controlled executor.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from . import ai as ai_mod

PATH = Path(__file__).resolve().parent.parent / "writeup_playbooks.json"
_LOCK = threading.RLock()
_MAX_TEXT = 20000
_MAX_PLAYBOOKS = 100

EXTRACT_SYSTEM = """You are the methodology-extraction module of an AUTHORIZED autonomous web \
penetration-testing platform. You receive the text of a PUBLIC security write-up \
(blog, Medium post, or bug-bounty report). Distill it into a REUSABLE testing \
methodology the agent can apply to a NEW authorized target of a similar kind.

Output STRICT JSON only (no prose, no markdown) with exactly these keys:
- "title": short title of the technique or write-up
- "summary": one or two plain sentences describing the core idea
- "target_profile": object {"tech": [lowercase framework/tech names], "target_types": [subset of "web","api","graphql","spa","mobile"], "keywords": [lowercase hints that signal this applies]}
- "vuln_classes": [vulnerability classes involved, e.g. "IDOR", "SSRF", "GraphQL introspection"]
- "techniques": [ up to 10 objects {"name": str, "where": short hint at the surface/endpoint/param, "how": ONE concise imperative test step, "wstg": OWASP WSTG id or "", "cwe": [integer CWE ids]} ]
- "attack_chain": [ordered short strings describing the end-to-end chain]
- "focus_endpoints": [endpoint/path patterns worth probing]
- "focus_params": [parameter names worth testing]

Rules: generalize into a methodology, never copy the write-up verbatim. Omit anything \
destructive (no data-wiping, no DoS). If a field is unknown, use an empty list or "". \
Keep it compact."""

_REQUIRED = ("title", "techniques")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _default() -> dict:
    return {"version": 1, "created": _now(), "updated": None, "playbooks": []}


def load() -> dict:
    with _LOCK:
        if PATH.exists():
            try:
                data = json.loads(PATH.read_text(encoding="utf-8"))
                data.setdefault("playbooks", [])
                return data
            except Exception:
                pass
        return _default()


def save(data: dict) -> None:
    with _LOCK:
        data["updated"] = _now()
        PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _coerce_str_list(v: Any, lower: bool = False, cap: int = 40) -> list[str]:
    out = []
    if isinstance(v, (list, tuple)):
        for x in v:
            s = str(x).strip()
            if s:
                out.append(s.lower() if lower else s)
    elif isinstance(v, str) and v.strip():
        out.append(v.strip().lower() if lower else v.strip())
    return out[:cap]


def _clean_playbook(raw: dict, *, source: str) -> dict:
    tp = raw.get("target_profile") or {}
    if not isinstance(tp, dict):
        tp = {}
    techniques = []
    for t in (raw.get("techniques") or [])[:10]:
        if not isinstance(t, dict):
            continue
        cwe = []
        for c in (t.get("cwe") or []):
            try:
                cwe.append(int(str(c).replace("CWE-", "").strip()))
            except Exception:
                pass
        techniques.append({
            "name": str(t.get("name") or "").strip()[:120],
            "where": str(t.get("where") or "").strip()[:160],
            "how": str(t.get("how") or "").strip()[:300],
            "wstg": str(t.get("wstg") or "").strip()[:20],
            "cwe": cwe[:5],
        })
    return {
        "id": "wp_" + secrets.token_hex(5),
        "title": str(raw.get("title") or "Untitled methodology").strip()[:160],
        "summary": str(raw.get("summary") or "").strip()[:600],
        "source": str(source or "pasted write-up")[:200],
        "target_profile": {
            "tech": _coerce_str_list(tp.get("tech"), lower=True),
            "target_types": _coerce_str_list(tp.get("target_types"), lower=True, cap=8),
            "keywords": _coerce_str_list(tp.get("keywords"), lower=True),
        },
        "vuln_classes": _coerce_str_list(raw.get("vuln_classes"), cap=20),
        "techniques": [t for t in techniques if t["name"]],
        "attack_chain": _coerce_str_list(raw.get("attack_chain"), cap=15),
        "focus_endpoints": _coerce_str_list(raw.get("focus_endpoints"), cap=30),
        "focus_params": _coerce_str_list(raw.get("focus_params"), lower=True, cap=40),
        "added": _now(),
    }


def analyze(text: str, *, source: str = "", provider: str = ai_mod.DEFAULT_PROVIDER,
            model: str | None = None, api_key: str | None = None,
            base_url: str | None = None, verify_tls: bool = True) -> dict:
    """Run the AI extraction over a pasted write-up. Returns {ok, playbook|error, usage}."""
    text = (text or "").strip()
    if len(text) < 80:
        return {"ok": False, "error": "Write-up text is too short to learn from."}
    res = ai_mod.structured_chat(
        EXTRACT_SYSTEM,
        {"writeup": text[:_MAX_TEXT]},
        role="analysis", provider=provider, model=model, api_key=api_key,
        base_url=base_url, verify_tls=verify_tls, max_tokens=1600,
        required_keys=_REQUIRED,
    )
    if res.get("error"):
        return {"ok": False, "error": res["error"], "usage": res.get("usage")}
    data = res.get("data")
    if not isinstance(data, dict) or not data.get("techniques"):
        return {"ok": False, "error": "Could not extract a methodology from that text.",
                "usage": res.get("usage")}
    playbook = _clean_playbook(data, source=source)
    playbook["model"] = f"{res.get('provider')}:{res.get('model')}"
    return {"ok": True, "playbook": playbook, "usage": res.get("usage")}


def add(playbook: dict) -> dict:
    with _LOCK:
        m = load()
        m["playbooks"].insert(0, playbook)
        m["playbooks"] = m["playbooks"][:_MAX_PLAYBOOKS]
        save(m)
    return playbook


def all_playbooks() -> list[dict]:
    return load().get("playbooks", [])


def remove(pid: str) -> bool:
    with _LOCK:
        m = load()
        before = len(m["playbooks"])
        m["playbooks"] = [p for p in m["playbooks"] if p.get("id") != pid]
        changed = len(m["playbooks"]) != before
        if changed:
            save(m)
    return changed


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if len(t) > 2}


def applicable(target_value: str = "", surfaces: list[str] | None = None,
               tech: list[str] | None = None, *, limit: int = 3,
               playbooks: list[dict] | None = None) -> list[dict]:
    """Rank stored playbooks against the current target and return the best matches.

    Scores overlap of declared tech, target types (vs discovered surfaces) and
    keyword hints (vs the target host + detected tech). Only positive-score
    playbooks are returned, so an irrelevant write-up is never force-applied.
    """
    pbs = playbooks if playbooks is not None else all_playbooks()
    surf = {str(s).lower() for s in (surfaces or [])}
    tech_set = {str(t).lower() for t in (tech or [])}
    hay = _tokens(target_value) | tech_set
    ranked = []
    for p in pbs:
        tp = p.get("target_profile") or {}
        score = 0
        score += 3 * len(tech_set & {str(x).lower() for x in tp.get("tech", [])})
        score += 2 * len(surf & {str(x).lower() for x in tp.get("target_types", [])})
        score += sum(1 for kw in tp.get("keywords", []) if str(kw).lower() in hay)
        # A write-up with no declared profile still applies broadly to web targets.
        if not tp.get("tech") and not tp.get("target_types") and ("web" in surf or not surf):
            score += 1
        if score > 0:
            ranked.append((score, p))
    ranked.sort(key=lambda x: (-x[0], x[1].get("added", "")), reverse=False)
    ranked.sort(key=lambda x: x[0], reverse=True)
    return [p for _, p in ranked[:max(1, limit)]]


def grounding_block(playbooks: list[dict], *, limit: int = 3) -> str:
    """Compact text handed to the planner / ReAct brain as grounded methodology."""
    pbs = (playbooks or [])[:limit]
    if not pbs:
        return ""
    lines = ["LEARNED METHODOLOGY (distilled from past write-ups — apply the parts that fit this target):"]
    for i, p in enumerate(pbs, 1):
        lines.append(f"[{i}] {p.get('title', 'Methodology')} — {p.get('summary', '')}".strip())
        vc = ", ".join(p.get("vuln_classes", [])[:6])
        if vc:
            lines.append(f"    vuln classes: {vc}")
        chain = " -> ".join(p.get("attack_chain", [])[:6])
        if chain:
            lines.append(f"    chain: {chain}")
        for t in p.get("techniques", [])[:6]:
            tag = ""
            if t.get("wstg") or t.get("cwe"):
                tag = " (" + "/".join(x for x in (t.get("wstg", ""),
                      ",".join(f"CWE-{c}" for c in t.get("cwe", []))) if x) + ")"
            where = f" @ {t['where']}" if t.get("where") else ""
            lines.append(f"    - {t.get('name', '')}{where}: {t.get('how', '')}{tag}")
        eps = ", ".join(p.get("focus_endpoints", [])[:8])
        if eps:
            lines.append(f"    endpoints to probe: {eps}")
        prm = ", ".join(p.get("focus_params", [])[:12])
        if prm:
            lines.append(f"    params to test: {prm}")
    return "\n".join(lines)
