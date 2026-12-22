"""Self-test for recon.target_memory — cross-run compounding memory (Phase 7).

Pure/offline: feeds fixture prior-run memory dicts through distill_prior +
prior_knowledge_block and asserts the distillation picks confirmed issues
(scope-matched, deduped across runs), learns vulnerable params, filters out
false positives and out-of-scope leakage, and that the prompt block is
SECRET-FREE (no recorded request/response bytes ever reach a prompt).

    python -m eval._targetmem_selftest
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import target_memory as tm  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# Two prior runs of one project, newest first. Candidates are stored as a dict
# keyed by id (as AssessmentMemory.candidates holds them).
ROWS = [
    {"target": "shop.example.com", "memory": {
        "candidates": {
            "c1": {"id": "c1", "category": "SQL injection", "title": "SQLi in search",
                   "endpoint": "https://shop.example.com/rest/products/search", "parameter": "q",
                   "severity": "high", "state": "confirmed", "wstg": "WSTG-INPV-05",
                   "cwe": ["CWE-89"], "updated": "2026-12-20 10:00:00",
                   "request_evidence": "GET ...q=' OR 1=1--  Authorization: Bearer SECRETTOKEN",
                   "response_evidence": "SQL syntax error near ... password=hunter2"},
            "c2": {"id": "c2", "category": "API security", "title": "IDOR on employees",
                   "endpoint": "https://shop.example.com/api/employees/42", "parameter": "id",
                   "severity": "high", "confidence": "confirmed", "wstg": "WSTG-ATHZ-04",
                   "cwe": ["CWE-639"]},
            "c3": {"id": "c3", "category": "Cross-site scripting", "title": "maybe xss",
                   "endpoint": "https://shop.example.com/x", "parameter": "name",
                   "state": "needs_manual_verification"},  # NOT confirmed -> excluded
        },
        "false_positives": [
            {"id": "f1", "title": "security.txt present", "endpoint": "https://shop.example.com/.well-known/security.txt",
             "reason": "benign recommended file"},
        ],
        "discovered_assets": {"subdomains": ["api.example.com", "shop.example.com", "evil-other.net"]},
    }},
    {"target": "shop.example.com", "memory": {
        "candidates": {
            # Same SQLi as run 1 (dedupe by category+endpoint+param) + a repeat
            # of the vulnerable param 'q' on another endpoint (reinforces ranking).
            "c1": {"id": "c1", "category": "SQL injection", "title": "SQLi in search",
                   "endpoint": "https://shop.example.com/rest/products/search", "parameter": "q",
                   "severity": "high", "state": "confirmed"},
            "c9": {"id": "c9", "category": "SQL injection", "title": "SQLi in filter",
                   "endpoint": "https://shop.example.com/rest/filter", "parameter": "q",
                   "severity": "high", "state": "confirmed"},
            # An out-of-scope finding (different host) must be dropped.
            "cz": {"id": "cz", "category": "SQL injection", "title": "elsewhere",
                   "endpoint": "https://not-in-scope.test/thing", "parameter": "zz",
                   "state": "confirmed"},
        },
    }},
]

SCOPE = {"shop.example.com", "api.example.com"}

d = tm.distill_prior(ROWS, SCOPE)

check(d["assessments_seen"] == 2, "counted both prior assessments")

# Confirmed: c1 (deduped across both runs), c2, c9 -> 3; c3 (unconfirmed) and cz
# (out of scope) excluded.
cats = [(c["category"], c["endpoint"], c["parameter"]) for c in d["confirmed"]]
check(len(d["confirmed"]) == 3, f"3 confirmed, got {len(d['confirmed'])}: {cats}")
eps = {c["endpoint"] for c in d["confirmed"]}
check("https://shop.example.com/rest/products/search" in eps, "SQLi search kept")
check("https://shop.example.com/api/employees/42" in eps, "IDOR kept (confidence=confirmed)")
check("https://shop.example.com/rest/filter" in eps, "second SQLi kept")
check(not any("not-in-scope" in e for e in eps), "out-of-scope confirmed dropped")
check(not any(c["parameter"] == "name" for c in d["confirmed"]), "unconfirmed XSS excluded")

# Deduped: the identical c1 across two runs appears once.
search_hits = [c for c in d["confirmed"] if c["endpoint"].endswith("/rest/products/search")]
check(len(search_hits) == 1, "duplicate confirmed deduped across runs")

# Learned vulnerable params: 'q' (seen twice) ranks before 'id' (once).
check(d["vulnerable_params"][0] == "q", f"'q' is top vulnerable param: {d['vulnerable_params']}")
check("id" in d["vulnerable_params"], "'id' learned as vulnerable param")

# False positives are scope-filtered and carried.
check(len(d["false_positives"]) == 1, "one in-scope FP kept")
check(d["false_positives"][0]["endpoint"].endswith("/.well-known/security.txt"), "FP endpoint kept")

# Known subdomains: in-scope only (evil-other.net dropped).
check("api.example.com" in d["known_subdomains"], "in-scope subdomain kept")
check("evil-other.net" not in d["known_subdomains"], "out-of-scope subdomain dropped")

# -------- prompt block is compact + SECRET-FREE ----------------------------
block = tm.prior_knowledge_block(d)
blob = str(block)
check("SECRETTOKEN" not in blob, "no request-evidence secret in prompt block")
check("hunter2" not in blob, "no response-evidence secret in prompt block")
check("request_evidence" not in blob and "response_evidence" not in blob, "no evidence bytes keys")
check("previously_confirmed" in block and len(block["previously_confirmed"]) == 3, "confirmed surfaced")
check(block["previously_vulnerable_params"][0] == "q", "vulnerable params surfaced ranked")
check("previously_false_positive" in block, "FPs surfaced")
check(all(set(c.keys()) <= {"category", "endpoint", "parameter", "wstg"} for c in block["previously_confirmed"]),
      "confirmed entries carry only safe fields")

# -------- scope=None (no restriction) and empty inputs ---------------------
d_all = tm.distill_prior(ROWS, None)
check(any("not-in-scope" in c["endpoint"] for c in d_all["confirmed"]), "no-scope keeps everything")
check(tm.distill_prior([], SCOPE)["confirmed"] == [], "empty rows -> empty")
check(tm.prior_knowledge_block({}) == {}, "empty distilled -> empty block")
check(tm.prior_knowledge_block(None) == {}, "None distilled -> empty block")

# Candidates stored as a LIST (not dict) are also handled.
d_list = tm.distill_prior([{"target": "t.example.com", "memory": {
    "candidates": [{"id": "x", "category": "CORS", "endpoint": "https://t.example.com/api",
                    "state": "confirmed"}]}}], {"t.example.com"})
check(len(d_list["confirmed"]) == 1, "list-form candidates handled")


# -------- regression re-check task seeding (Phase 7 depth) -----------------
tasks = tm.regression_tasks(d)
check(len(tasks) == 3, f"one regression task per confirmed issue, got {len(tasks)}")
check(all(t["action"] == "regression_recheck" for t in tasks), "tasks use regression_recheck action")
check(all(t["priority"] == 10 for t in tasks), "regression tasks are high priority (low number)")
check(all(t["target"] for t in tasks), "each task targets the confirmed endpoint")
check(any("parameter 'q'" in t["reason"] for t in tasks), "reason names the vulnerable parameter")
ids = [t["id"] for t in tasks]
check(len(set(ids)) == len(ids), "task ids are unique/stable per (cat,endpoint,param)")
check(all(i.startswith("regression:") for i in ids), "task ids namespaced")
check(tm.regression_tasks({}) == [] and tm.regression_tasks(None) == [], "empty distilled -> no tasks")

# They actually seed into AssessmentMemory (prioritized, deduped, persisted).
from recon.autonomous_memory import AssessmentMemory  # noqa: E402
mem = AssessmentMemory(target="shop.example.com")
for t in tasks:
    mem.add_task(t["id"], t["action"], t["target"], t["reason"], priority=t["priority"])
for t in tasks:  # idempotent — a second seed must not duplicate
    mem.add_task(t["id"], t["action"], t["target"], t["reason"], priority=t["priority"])
check(len(mem.unresolved_tasks) == 3, "tasks seeded once (idempotent add_task)")
check(mem.unresolved_tasks[0]["priority"] == 10, "regression tasks sort to the front")
check(mem.unresolved_tasks[0]["id"] in ids, "seeded task is a regression task")
check(all(t["id"] in ids for t in mem.summary_for_ai()["pending_tasks"]), "regression tasks visible to planner summary")

print(f"target-memory self-test PASS ({CHECKS} asserts)")
