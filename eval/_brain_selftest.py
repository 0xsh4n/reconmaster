"""Offline self-test for the Phase 1 ReAct brain — no model, no network, no Docker.

Drives recon.react_brain.ReActBrain with a scripted fake model and fake
executor to prove the loop mechanics independently of a live LLM:

  * malformed / unknown-tool call -> self-repair (re-ask, do not execute)
  * validator evidence -> a confirmed candidate (deterministic proof, not the model's word)
  * a repeated call -> detected as a dead end and NOT re-executed
  * explicit done -> clean termination with the model's stop_reason

    python -m eval._brain_selftest
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from recon import react_brain as rb  # noqa: E402


class _Spec:
    def __init__(self, name, desc, intrusive):
        self.name, self.description, self.intrusive = name, desc, intrusive


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def execute(self, action):
        self.calls.append(action.tool_name)
        if action.tool_name == "sqli_validate":
            return {"ok": True, "skipped": False, "tool": "sqli_validate", "data": {"findings": [{
                "url": "http://t/users/v1/1", "parameter": "id", "title": "SQLi in id",
                "severity": "high", "confidence": "confirmed", "technique": "boolean-diff",
                "evidence": "true/false responses differ", "payload": "1 OR 1=1",
                "method": "GET", "description": "d", "remediation": "parameterize",
            }]}}
        return {"ok": True, "skipped": False, "tool": action.tool_name, "data": {}}


class FakeMemory:
    def __init__(self):
        self.candidates = {}

    def upsert_candidate(self, cand):
        self.candidates[cand["id"]] = cand
        return cand

    def summary_for_ai(self):
        return {}

    def record_usage(self, usage):
        pass


class FakeAnalyst:
    @staticmethod
    def _cid(category, endpoint, token=""):
        return f"{category}|{endpoint}|{token}"


class FakeScope:
    def is_mode_allowed(self, spec):
        return True, "ok"


class ScriptedChat:
    """Returns a fixed sequence of model replies; records how many times called."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.n = 0

    def __call__(self, system, payload, **kwargs):
        reply = self.replies[min(self.n, len(self.replies) - 1)]
        self.n += 1
        return {"data": reply, "usage": None, "error": None,
                "provider": "fake", "model": "fake", "role": "planner"}


SCRIPT = [
    # 1) unknown tool -> must be rejected via self-repair, NOT executed
    {"thought": "param id smells like SQLi", "hypotheses": [{"id": "h1", "statement": "SQLi in id", "status": "open"}],
     "action": {"tool": "bogus_tool", "args": {"urls": ["http://t/users/v1/1"]}, "rationale": "x"},
     "finding": None, "done": False},
    # 2) valid validator call -> executes, evidence becomes a confirmed candidate
    {"thought": "validate it", "action": {"tool": "sqli_validate", "args": {"urls": ["http://t/users/v1/1"]},
     "rationale": "confirm SQLi"}, "done": False},
    # 3) repeat the exact same call -> dead-end, must NOT execute again
    {"thought": "retry", "action": {"tool": "sqli_validate", "args": {"urls": ["http://t/users/v1/1"]}}, "done": False},
    # 4) stop
    {"thought": "proven, stopping", "action": None, "done": True, "stop_reason": "hypothesis_proven"},
]


def _check(label, got, want):
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}: got {got!r}, want {want!r}")
    return ok


def main() -> int:
    events = []
    execu = FakeExecutor()
    mem = FakeMemory()
    tools = {"sqli_validate": _Spec("sqli_validate", "SQLi validation", True),
             "http_probe": _Spec("http_probe", "HTTP probe", False)}

    brain = rb.ReActBrain(
        executor=execu, memory=mem, scope=FakeScope(), analyst=FakeAnalyst(),
        ai_cfg={"api_key": "test", "provider": "fake", "model": "fake", "base_url": "http://x"},
        emit=lambda kind, phase, summary, **kw: events.append((kind, summary)),
        available_tools=tools, chat_fn=ScriptedChat(SCRIPT),
        config=rb.ReActConfig(max_steps=8),
    )
    result = brain.run({"target": "t", "base_url": "http://t"}, goal="prove SQLi")

    ok = True
    ok &= _check("loop ran", result["ran"], True)
    ok &= _check("sqli_validate executed exactly once (repeat blocked)",
                 execu.calls.count("sqli_validate"), 1)
    ok &= _check("bogus_tool never executed", "bogus_tool" in execu.calls, False)
    ok &= _check("one confirmed candidate ingested", len(mem.candidates), 1)
    cand = next(iter(mem.candidates.values()))
    ok &= _check("candidate is SQLi", cand["category"], "SQL injection")
    ok &= _check("candidate is confirmed (oracle-proven)", cand["state"], "confirmed")
    ok &= _check("candidates_added counted", result["candidates_added"] >= 1, True)
    ok &= _check("stopped on model done", result["stop_reason"], "hypothesis_proven")
    kinds = [k for k, _ in events]
    ok &= _check("emitted an ACTION event", "ACTION" in kinds, True)
    ok &= _check("emitted a self-repair OBSERVATION",
                 any(k == "OBSERVATION" and "bogus_tool" in s for k, s in events), True)

    print()
    print("BRAIN SELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
