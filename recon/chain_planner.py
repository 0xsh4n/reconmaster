"""Attack-chain planner — reason like an attacker, not a scanner.

A scanner reports a list of isolated bugs. An attacker reads that same list and
asks "what do these add up to?": an SSRF that reaches cloud metadata is a path
to IAM credentials and account takeover; an IDOR plus a mass-assignment is
account takeover; an SSTI is remote code execution. This module is a pure,
deterministic rule engine that composes the finding set into ordered **attack
chains**, each with a step-by-step path, the contributing findings, a combined
impact and severity, and a kill-chain phase tagging.

Design:

* ``_classify(finding)`` maps a finding (by category / title / severity /
  source) to capability tags (``ssrf``, ``ssrf_cloud``, ``ssti``, ``idor``,
  ``mass_assignment`` …) — tolerant of the several finding shapes the engine
  produces (DAST candidates, SAST source findings, business-logic, injection).
* ``CHAIN_RULES`` is an AND-of-groups predicate set: a rule fires when every
  required group is satisfied by at least one finding. One group = OR over a set
  of acceptable tags. Rules can be ``suppressed_by`` a stronger rule.
* ``plan_chains(findings)`` fires the rules, fills each chain's step templates
  with the contributing endpoints, sets confidence (confirmed only when every
  contributor is a confirmed dynamic finding), de-dupes/suppresses and ranks.
* ``synthesize_chain_finding`` renders a chain as a report item (its own lane —
  chains reference endpoints but are not themselves one HTTP request).
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["classify_finding", "CHAIN_RULES", "plan_chains", "synthesize_chain_finding"]

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def classify_finding(f: dict) -> set[str]:
    """Capability tags for one finding, from its category / title / severity."""
    cat = str(f.get("category") or "").lower()
    title = str(f.get("title") or "").lower()
    sev = str(f.get("severity") or "").lower()
    blob = f"{cat} {title}"
    tags: set[str] = set()

    def has(*subs: str) -> bool:
        return any(s in blob for s in subs)

    if has("request forgery", "ssrf"):
        tags.add("ssrf")
        # SSRF is only escalated to critical when a cloud provider is reached.
        if sev == "critical":
            tags.add("ssrf_cloud")
    if has("template injection", "ssti"):
        tags.add("ssti")
    if has("sql injection", "sqli"):
        tags.add("sqli")
    if has("cross-site scripting", "xss"):
        tags.add("xss")
    if has("broken access control", "idor", "object-level", "bola"):
        tags.add("idor")
    if has("missing authorization", "missing authz") or ("authorization" in cat and "missing" in title):
        tags.add("missing_authz")
    if has("mass assignment"):
        tags.add("mass_assignment")
    if has("parameter tampering"):
        tags.add("param_tampering")
    if has("idempotency", "replay", "race condition"):
        tags.add("replay")
    if has("open redirect"):
        tags.add("open_redirect")
    if has("cors"):
        tags.add("cors")
    if has("traversal"):
        tags.add("path_traversal")
    if has("introspection", "graphql"):
        tags.add("graphql_introspection")
    if has("command injection", "os command") or re.search(r"\brce\b", blob):
        tags.add("command_injection")  # NB: word-bounded 'rce' — "source" is not RCE
    if has("deserialization"):
        tags.add("deserialization")
    if has("secret", "hardcoded", "credential", "api key", "token") and has("expos", "disclos", "hardcoded", "leak"):
        tags.add("secret_exposure")
    return tags


def _is_confirmed(f: dict) -> bool:
    return str(f.get("confidence") or "").lower() == "confirmed"


# Each rule: requires = AND list of groups; a group {key, tags} is satisfied by
# any finding carrying any of `tags`. steps use {key} placeholders.
CHAIN_RULES: list[dict] = [
    {
        "id": "ssrf-cloud-cred", "name": "SSRF → cloud metadata → credential theft → account takeover",
        "severity": "critical", "requires": [{"key": "ssrf", "tags": ["ssrf_cloud"]}],
        "steps": [
            "Exploit the SSRF at {ssrf} to request the cloud metadata service (169.254.169.254 / metadata.google.internal).",
            "Read the instance IAM role credentials (AccessKeyId / SecretAccessKey / token).",
            "Use the stolen credentials against the cloud API to pivot into the account and its data stores.",
        ],
        "impact": "Full cloud account / infrastructure compromise via stolen IAM credentials.",
        "kill_chain": ["Initial Access", "Credential Access", "Privilege Escalation", "Impact"],
    },
    {
        "id": "ssrf-internal", "name": "SSRF → internal network / service pivot",
        "severity": "high", "requires": [{"key": "ssrf", "tags": ["ssrf"]}],
        "suppressed_by": ["ssrf-cloud-cred"],
        "steps": [
            "Use the SSRF at {ssrf} to reach services not exposed to the internet (loopback, internal hosts, admin panels).",
            "Enumerate and interact with those internal services from the server's trusted position.",
        ],
        "impact": "Access to internal-only services and data from the server's network position.",
        "kill_chain": ["Initial Access", "Discovery", "Lateral Movement"],
    },
    {
        "id": "ssti-rce", "name": "SSTI → template sandbox escape → RCE",
        "severity": "critical", "requires": [{"key": "ssti", "tags": ["ssti"]}],
        "steps": [
            "Confirm template evaluation at {ssti}.",
            "Escalate the expression to reach the engine's object graph and break out of the sandbox.",
            "Execute operating-system commands on the application server.",
        ],
        "impact": "Remote code execution on the application server.",
        "kill_chain": ["Initial Access", "Execution", "Impact"],
    },
    {
        "id": "cmdinj-rce", "name": "Command injection → RCE",
        "severity": "critical", "requires": [{"key": "ci", "tags": ["command_injection"]}],
        "steps": [
            "Reach the command sink identified at {ci} with attacker-controlled input.",
            "Inject shell metacharacters to run arbitrary commands on the host.",
        ],
        "impact": "Remote code execution on the application server.",
        "kill_chain": ["Execution", "Impact"],
    },
    {
        "id": "deser-rce", "name": "Insecure deserialization → gadget chain → RCE",
        "severity": "critical", "requires": [{"key": "d", "tags": ["deserialization"]}],
        "steps": [
            "Deliver a crafted serialized object to the sink at {d}.",
            "Trigger a gadget chain during deserialization to execute code.",
        ],
        "impact": "Remote code execution via an untrusted-deserialization gadget chain.",
        "kill_chain": ["Execution", "Impact"],
    },
    {
        "id": "ato-idor-massassign", "name": "IDOR + mass assignment → account takeover / privilege escalation",
        "severity": "critical",
        "requires": [{"key": "idor", "tags": ["idor"]}, {"key": "ma", "tags": ["mass_assignment"]}],
        "steps": [
            "Use the object-level authorization flaw at {idor} to address another user's record.",
            "Combine it with the mass-assignment flaw at {ma} to set a privileged field (role / isAdmin / verified).",
            "Take over or elevate the targeted account.",
        ],
        "impact": "Account takeover and privilege escalation across tenant boundaries.",
        "kill_chain": ["Access", "Privilege Escalation", "Impact"],
    },
    {
        "id": "privesc-massassign", "name": "Mass assignment → privilege escalation",
        "severity": "high", "requires": [{"key": "ma", "tags": ["mass_assignment"]}],
        "suppressed_by": ["ato-idor-massassign"],
        "steps": [
            "Add a privileged field (role / isAdmin / is_staff) to the request at {ma}.",
            "Gain elevated privileges the server failed to protect.",
        ],
        "impact": "Privilege escalation to administrative capabilities.",
        "kill_chain": ["Privilege Escalation"],
    },
    {
        "id": "sqli-exfil", "name": "SQLi → database exfiltration → credential dump → auth bypass",
        "severity": "critical", "requires": [{"key": "sqli", "tags": ["sqli"]}],
        "steps": [
            "Exploit the SQL injection at {sqli} to read arbitrary tables.",
            "Dump the user/credential tables and crack or reuse password hashes.",
            "Authenticate as a privileged user or bypass authentication entirely.",
        ],
        "impact": "Full database disclosure and authentication bypass.",
        "kill_chain": ["Credential Access", "Collection", "Privilege Escalation"],
    },
    {
        "id": "xss-session", "name": "XSS → session/cookie theft → account takeover",
        "severity": "high", "requires": [{"key": "xss", "tags": ["xss"]}],
        "steps": [
            "Deliver the XSS payload at {xss} to a victim session.",
            "Exfiltrate the session cookie or act in the victim's authenticated context.",
        ],
        "impact": "Victim account takeover via stolen session.",
        "kill_chain": ["Execution", "Credential Access", "Impact"],
    },
    {
        "id": "cors-theft", "name": "Permissive CORS → cross-origin data theft",
        "severity": "high", "requires": [{"key": "cors", "tags": ["cors"]}],
        "steps": [
            "Host an attacker page that issues credentialed cross-origin requests to {cors}.",
            "Read the reflected response (the permissive CORS policy allows it) and exfiltrate the victim's data.",
        ],
        "impact": "Cross-origin theft of authenticated user data.",
        "kill_chain": ["Collection", "Exfiltration"],
    },
    {
        "id": "redirect-oauth", "name": "Open redirect → OAuth token / code theft",
        "severity": "high", "requires": [{"key": "redir", "tags": ["open_redirect"]}],
        "steps": [
            "Craft an authorization URL whose redirect lands on the open redirect at {redir}.",
            "Capture the leaked OAuth code / token from the redirect and assume the victim's session.",
        ],
        "impact": "Authentication token theft through a trusted redirect.",
        "kill_chain": ["Credential Access", "Impact"],
    },
    {
        "id": "gql-mutation-abuse", "name": "GraphQL introspection + mutation abuse (IDOR / mass assignment)",
        "severity": "high",
        "requires": [{"key": "gql", "tags": ["graphql_introspection"]},
                     {"key": "abuse", "tags": ["mass_assignment", "idor"]}],
        "steps": [
            "Read the full schema via introspection at {gql} to discover hidden/admin mutations.",
            "Invoke a discovered mutation and abuse the object-level / mass-assignment flaw at {abuse}.",
        ],
        "impact": "Targeted abuse of privileged GraphQL operations the schema was hiding.",
        "kill_chain": ["Discovery", "Privilege Escalation", "Impact"],
    },
    {
        "id": "payment-bypass", "name": "Parameter tampering → payment / workflow bypass",
        "severity": "high", "requires": [{"key": "pt", "tags": ["param_tampering"]}],
        "steps": [
            "Tamper the price / quantity / status field at {pt} with a server-untrusted value.",
            "Complete the workflow at the manipulated price or state.",
        ],
        "impact": "Financial loss or workflow bypass from client-trusted values.",
        "kill_chain": ["Impact"],
    },
    {
        "id": "double-spend", "name": "Missing idempotency → double-spend",
        "severity": "high", "requires": [{"key": "rp", "tags": ["replay"]}],
        "steps": [
            "Replay the once-only action at {rp} (concurrently for a race).",
            "Redeem a coupon / gift card / transfer more than once.",
        ],
        "impact": "Monetary double-spend from missing single-use enforcement.",
        "kill_chain": ["Impact"],
    },
    {
        "id": "traversal-secret", "name": "Path traversal → secret read → escalation",
        "severity": "high", "requires": [{"key": "tr", "tags": ["path_traversal"]}],
        "steps": [
            "Traverse to configuration/secret files via {tr}.",
            "Read credentials or keys and reuse them to escalate.",
        ],
        "impact": "Disclosure of server secrets leading to further compromise.",
        "kill_chain": ["Credential Access", "Privilege Escalation"],
    },
    {
        "id": "secret-authbypass", "name": "Exposed secret → forge tokens → auth bypass",
        "severity": "high", "requires": [{"key": "sx", "tags": ["secret_exposure"]}],
        "steps": [
            "Recover the exposed secret / signing key from {sx}.",
            "Forge session tokens or signatures and authenticate as any user.",
        ],
        "impact": "Authentication bypass via a disclosed signing secret.",
        "kill_chain": ["Credential Access", "Privilege Escalation"],
    },
]


def _primary(findings: list[dict]) -> dict:
    """Pick the strongest finding for a group: confirmed first, then severity."""
    return sorted(findings, key=lambda f: (_is_confirmed(f), _SEV_RANK.get(str(f.get("severity") or "").lower(), 0)),
                  reverse=True)[0]


def _endpoint(f: dict) -> str:
    return str(f.get("endpoint") or f.get("url") or f.get("location") or f.get("asset") or "the affected endpoint")


def plan_chains(findings: list[dict]) -> list[dict]:
    """Compose findings into ranked attack chains."""
    tagged: list[tuple[set, dict]] = [(classify_finding(f), f) for f in (findings or [])]

    def group_matches(tags: list[str]) -> list[dict]:
        want = set(tags)
        return [f for tg, f in tagged if tg & want]

    chains: list[dict] = []
    fired: set[str] = set()
    for rule in CHAIN_RULES:
        groups = rule["requires"]
        picks: dict[str, dict] = {}
        ok = True
        for g in groups:
            matches = group_matches(g["tags"])
            if not matches:
                ok = False
                break
            picks[g["key"]] = _primary(matches)
        if not ok:
            continue
        fired.add(rule["id"])
        contributors: list[dict] = []
        seen_ids: set[int] = set()
        ph: dict[str, str] = {}
        for key, f in picks.items():
            ph[key] = _endpoint(f)
            if id(f) not in seen_ids:
                seen_ids.add(id(f))
                contributors.append({
                    "category": f.get("category"), "title": f.get("title"),
                    "severity": f.get("severity"), "confidence": f.get("confidence"),
                    "endpoint": _endpoint(f), "source": f.get("source"),
                })
        steps = [s.format(**ph) for s in rule["steps"]]
        confidence = "confirmed" if all(_is_confirmed(c) for c in contributors) else "tentative"
        chains.append({
            "id": rule["id"], "name": rule["name"], "severity": rule["severity"],
            "confidence": confidence, "length": len(contributors),
            "impact": rule["impact"], "kill_chain": rule["kill_chain"],
            "steps": steps, "contributors": contributors,
            "suppressed_by": rule.get("suppressed_by", []),
        })

    # Drop a chain when a stronger chain that supersedes it also fired.
    live = [c for c in chains if not any(s in fired for s in c["suppressed_by"])]
    live.sort(key=lambda c: (_SEV_RANK.get(c["severity"], 0), c["length"],
                             c["confidence"] == "confirmed"), reverse=True)
    for c in live:
        c.pop("suppressed_by", None)
    return live


def synthesize_chain_finding(chain: dict) -> dict:
    """Render a chain as a report item (its own lane — references endpoints)."""
    eps = [c["endpoint"] for c in chain.get("contributors", [])]
    return {
        "category": "Attack chain",
        "title": chain["name"][:180],
        "severity": chain["severity"],
        "confidence": chain["confidence"],
        "endpoint": eps[0] if eps else "",
        "impact": chain["impact"],
        "kill_chain": chain["kill_chain"],
        "reproduction_steps": chain["steps"],
        "evidence": "Composed from: " + "; ".join(
            f"{c['category']} @ {c['endpoint']}" for c in chain.get("contributors", [])),
        "description": (f"Attack chain '{chain['name']}' composed from {chain['length']} "
                        f"finding(s): {chain['impact']}"),
        "remediation": "Break any single link in the chain; prioritize the highest-impact root cause.",
        "source": "chain_planner",
        "chain_id": chain["id"],
        "contributors": chain.get("contributors", []),
    }
