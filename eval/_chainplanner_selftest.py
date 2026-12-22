"""Self-test for the attack-chain planner (recon.chain_planner).

Fully offline/deterministic — no model, network or engine. Exercises finding
classification (across DAST / SAST / business-logic / injection shapes), the
AND-of-groups rule engine, step-template substitution with real endpoints,
confidence (confirmed only when every contributor is confirmed), suppression of
weaker chains by stronger ones, ranking, and chain-finding synthesis.

    python -m eval._chainplanner_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import chain_planner as cp   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def F(category, *, severity="high", confidence="confirmed", endpoint="https://t/x", title="", source="dast"):
    return {"category": category, "severity": severity, "confidence": confidence,
            "endpoint": endpoint, "title": title or category, "source": source}


def by_id(chains):
    return {c["id"]: c for c in chains}


# ════════════════════════════════════════════════════════════ classification
check("ssrf_cloud" in cp.classify_finding(F("Server-side request forgery", severity="critical")), "critical SSRF -> ssrf_cloud")
check("ssrf_cloud" not in cp.classify_finding(F("Server-side request forgery", severity="high")), "high SSRF not cloud")
check("ssti" in cp.classify_finding(F("Server-side template injection")), "ssti tag")
check("idor" in cp.classify_finding(F("Broken access control", title="object-level authorization")), "idor tag")
check("mass_assignment" in cp.classify_finding(F("Business logic flaw", title="Mass assignment — role on PUT /p")), "mass-assign from title")
check("param_tampering" in cp.classify_finding(F("Business logic flaw", title="Parameter tampering — price on POST /buy")), "param-tamper from title")
check("replay" in cp.classify_finding(F("Business logic flaw", title="Missing idempotency (replay) on /redeem")), "replay from title")
check("command_injection" in cp.classify_finding(F("Command injection", source="source_sink")), "cmd-injection tag")
check("graphql_introspection" in cp.classify_finding(F("GraphQL introspection enabled")), "graphql tag")
check(cp.classify_finding(F("Security header missing", title="x-frame-options")) == set(), "benign finding has no tags")
# Regression (caught in the live run): "Source map exposed" contains the substring
# "rce" but is NOT command injection.
check("command_injection" not in cp.classify_finding(F("Source map exposed", title="Exposed JavaScript source map")), "'source' must not be tagged command_injection")
check("command_injection" in cp.classify_finding(F("Command injection", source="source_sink")), "real command injection still tagged")


# ════════════════════════════════════════════════════════════ single-finding chains
chains = cp.plan_chains([F("Server-side request forgery", severity="critical", endpoint="https://t/fetch?url=x")])
c = by_id(chains)
check("ssrf-cloud-cred" in c, "cloud SSRF fires the metadata chain")
check("ssrf-internal" not in c, "weaker internal-SSRF chain suppressed by the cloud chain")
check(c["ssrf-cloud-cred"]["severity"] == "critical" and c["ssrf-cloud-cred"]["confidence"] == "confirmed", "chain severity/confidence")
check("https://t/fetch?url=x" in c["ssrf-cloud-cred"]["steps"][0], "endpoint substituted into step template")

# A high (non-cloud) SSRF fires only the internal-pivot chain.
chains = cp.plan_chains([F("Server-side request forgery", severity="high")])
c = by_id(chains)
check("ssrf-internal" in c and "ssrf-cloud-cred" not in c, "non-cloud SSRF -> internal chain only")

check("ssti-rce" in by_id(cp.plan_chains([F("Server-side template injection", severity="critical")])), "SSTI -> RCE chain")
check("sqli-exfil" in by_id(cp.plan_chains([F("SQL injection", severity="critical")])), "SQLi -> exfil chain")


# ════════════════════════════════════════════════════════════ multi-finding super-chain
findings = [
    F("Broken access control", title="object-level authorization (IDOR)", endpoint="https://t/api/users/1"),
    F("Business logic flaw", title="Mass assignment — role on PUT /api/users/1", endpoint="https://t/api/users/1"),
]
chains = cp.plan_chains(findings)
c = by_id(chains)
check("ato-idor-massassign" in c, "IDOR + mass-assign fires the ATO super-chain")
check("privesc-massassign" not in c, "standalone mass-assign chain suppressed by the ATO super-chain")
ato = c["ato-idor-massassign"]
check(ato["length"] == 2 and ato["severity"] == "critical", "super-chain has 2 contributors, critical")
check("https://t/api/users/1" in ato["steps"][0] and "https://t/api/users/1" in ato["steps"][1], "both endpoints substituted")

# Mass-assignment alone (no IDOR) -> the standalone privesc chain fires.
chains = cp.plan_chains([F("Business logic flaw", title="Mass assignment — isAdmin")])
check("privesc-massassign" in by_id(chains), "mass-assign alone -> privesc chain")


# ════════════════════════════════════════════════════════════ confidence rollup
findings = [
    F("GraphQL introspection enabled", severity="medium", confidence="confirmed", endpoint="https://t/graphql"),
    F("Business logic flaw", title="Mass assignment — role", confidence="needs-validation", endpoint="https://t/api/u"),
]
c = by_id(cp.plan_chains(findings))
check("gql-mutation-abuse" in c, "graphql + mass-assign fires the mutation-abuse chain")
check(c["gql-mutation-abuse"]["confidence"] == "tentative", "chain is tentative when any contributor is unconfirmed")

# Source (static) findings never count as 'confirmed' for the chain.
c = by_id(cp.plan_chains([F("Command injection", confidence="static-taint", source="source_sink")]))
check(c["cmdinj-rce"]["confidence"] == "tentative", "static source finding -> tentative chain")


# ════════════════════════════════════════════════════════════ ranking + synthesis
findings = [
    F("Server-side template injection", severity="critical", endpoint="https://t/tmpl"),      # critical
    F("Cross-site scripting", severity="high", endpoint="https://t/x"),                        # high
    F("GraphQL introspection enabled", severity="medium", endpoint="https://t/graphql"),       # medium
]
chains = cp.plan_chains(findings)
check(chains[0]["severity"] == "critical", "chains ranked by severity (critical first)")
check(all("suppressed_by" not in ch for ch in chains), "internal suppression field stripped from output")

syn = cp.synthesize_chain_finding(by_id(cp.plan_chains([
    F("Server-side request forgery", severity="critical", endpoint="https://t/fetch")]))["ssrf-cloud-cred"])
check(syn["category"] == "Attack chain" and syn["source"] == "chain_planner", "synth category/source")
check(syn["severity"] == "critical" and syn["confidence"] == "confirmed", "synth severity/confidence")
check(syn["endpoint"] == "https://t/fetch" and "kill_chain" in syn and len(syn["reproduction_steps"]) >= 3, "synth fields")
check("Composed from:" in syn["evidence"], "synth evidence lists contributors")

check(cp.plan_chains([]) == [], "no findings -> no chains")
check(cp.plan_chains([F("Security header missing")]) == [], "unchainable finding -> no chains")

print(f"chain-planner self-test PASS ({CHECKS} asserts)")
