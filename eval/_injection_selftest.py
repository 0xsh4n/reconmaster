"""Self-test for the dynamic injection core (recon.injection): SSTI, SSRF, GraphQL.

Fully offline/deterministic — no model, network, Docker or engine. Exercises
template-polyglot generation and the SSTI eval oracle (incl. the
reflected-but-not-evaluated true negative), URL-param classification, SSRF probe
targets + metadata/file signature detection (with a baseline-present true
negative), GraphQL endpoint detection + introspection/suggestion oracles, and
finding synthesis (severity escalation, WSTG/CWE, confidence).

    python -m eval._injection_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import injection as inj   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ════════════════════════════════════════════════════════════ SSTI
probes = inj.make_ssti_probes(191, 193)   # product 36863
check(len(probes) == len(inj.SSTI_SYNTAXES), "one probe per template syntax")
jinja = next(p for p in probes if p["payload"].startswith("{{"))
check(jinja["payload"] == "{{191*193}}" and jinja["marker"] == "36863", "jinja payload + marker")

# Evaluated: product present, expression gone -> confirmed.
v = inj.detect_ssti(jinja, "Hello 36863 world")
check(v["verdict"] == "confirmed" and "Jinja2" in v["engine"], "SSTI confirmed when product evaluated")
# Reflected literally: not SSTI (XSS surface) -> reflected, NOT confirmed.
v = inj.detect_ssti(jinja, "You searched for {{191*193}}")
check(v["verdict"] == "reflected", "SSTI reflected-not-evaluated true negative")
# Product already in the page at baseline -> not attributable, not confirmed.
v = inj.detect_ssti(jinja, "total 36863", baseline_body="total 36863")
check(v["verdict"] == "none", "SSTI not confirmed when product present at baseline")
# Nothing at all.
check(inj.detect_ssti(jinja, "unrelated page")["verdict"] == "none", "SSTI none when absent")
# Distinct operands give a distinctive marker.
p2 = inj.make_ssti_probes(123, 457)
check(next(x for x in p2 if x["payload"].startswith("${"))["marker"] == str(123 * 457), "operands drive marker")


# ════════════════════════════════════════════════════════════ SSRF
check(inj.classify_url_param("url") and inj.classify_url_param("redirect_uri")
      and inj.classify_url_param("imageUrl") and inj.classify_url_param("callback"), "url-ish params classified")
check(not inj.classify_url_param("username") and not inj.classify_url_param("price"), "non-url params not classified")

tgts = inj.ssrf_probe_targets()
providers = {t["provider"] for t in tgts}
check({"aws", "gcp", "internal", "file"} <= providers, "probe targets cover aws/gcp/internal/file")
tgts_c = inj.ssrf_probe_targets(canary="http://abc.oast.live/")
check(tgts_c[0]["provider"] == "oob", "canary target comes first")

check(inj.detect_ssrf_response("ami-id\nami-launch-index\niam/security-credentials/role")["provider"] == "aws", "aws metadata signature")
check(inj.detect_ssrf_response("computeMetadata/v1/project/project-id")["provider"] == "gcp", "gcp metadata signature")
check(inj.detect_ssrf_response("root:x:0:0:root:/root:/bin/bash")["provider"] == "file", "passwd signature")
check(inj.detect_ssrf_response("just a normal page")["matched"] is False, "no signature on benign body")

# Confirmed by callback.
check(inj.decide_ssrf({"sample": ""}, canary_hit=True)["verdict"] == "confirmed", "SSRF confirmed by OOB callback")
# Confirmed by metadata signature absent at baseline.
v = inj.decide_ssrf({"sample": "instance-id i-0abc ami-id ami-123"},
                    baseline_resp={"sample": "home page"})
check(v["verdict"] == "confirmed" and v["provider"] == "aws", "SSRF confirmed by metadata signature")
# True negative: signature already present at baseline -> not attributable.
v = inj.decide_ssrf({"sample": "ami-id x"}, baseline_resp={"sample": "ami-id x"})
check(v["verdict"] == "inconclusive", "SSRF not confirmed when signature present at baseline")
check(inj.decide_ssrf({"sample": "nothing"})["verdict"] == "inconclusive", "SSRF inconclusive without signal")


# ════════════════════════════════════════════════════════════ GraphQL
check(inj.is_graphql_endpoint("https://t/graphql"), "graphql path")
check(inj.is_graphql_endpoint("https://t/api/graphql?x=1"), "api/graphql path")
check(inj.is_graphql_endpoint("https://t/submit", body='{"query":"{me}"}'), "graphql by body")
check(not inj.is_graphql_endpoint("https://t/users"), "non-graphql path")

check('"data"' not in inj.minimal_graphql_probe() and "__typename" in inj.minimal_graphql_probe(), "minimal probe")
check("__schema" in inj.introspection_query(), "introspection query")

check(inj.detect_graphql_response('{"data":{"__typename":"Query"}}'), "graphql response detected (data)")
check(inj.detect_graphql_response('{"errors":[{"message":"x","locations":[{"line":1}]}]}'), "graphql response detected (errors)")
check(not inj.detect_graphql_response("<html>not graphql</html>"), "non-graphql response")

di = inj.detect_introspection('{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"},{"name":"Query"}]}}}')
check(di["enabled"] and di["types"] >= 2, "introspection enabled detected + type count")
check(not inj.detect_introspection('{"errors":[{"message":"introspection disabled"}]}')["enabled"], "introspection disabled")

ds = inj.detect_field_suggestion('{"errors":[{"message":"Cannot query field __typenam. Did you mean __typename?"}]}')
check(ds["enabled"] and "did you mean" in ds["evidence"].lower(), "field suggestion detected")
check(not inj.detect_field_suggestion('{"errors":[{"message":"Syntax error"}]}')["enabled"], "no false suggestion")

batch = inj.alias_batch_query("__typename", 50)
check(batch.count("__typename") == 50 and "a49:" in batch, "alias batch has N aliases")


# ════════════════════════════════════════════════════════════ synthesis
f = inj.synthesize_finding("SSTI", "https://t/p?q=x", "GET", param="q",
                           payload="{{191*193}}", engine="Jinja2",
                           verdict={"verdict": "confirmed", "evidence": "evaluated to 36863"})
check(f["category"] == "Server-side template injection" and f["severity"] == "critical", "SSTI critical")
check(f["cwe"] == "CWE-1336" and f["wstg"] == "WSTG-INPV-18" and f["source"] == "injection", "SSTI grounding")
check(f["confidence"] == "confirmed" and f["engine"] == "Jinja2" and len(f["reproduction_steps"]) == 3, "SSTI finding shape")

# SSRF severity escalates to critical when a cloud provider is reached.
f = inj.synthesize_finding("SSRF", "https://t/f?url=x", "GET", param="url", payload="http://169.254.169.254/",
                           verdict={"verdict": "confirmed", "provider": "aws", "evidence": "ami-id"})
check(f["severity"] == "critical" and f["cwe"] == "CWE-918", "SSRF to cloud metadata is critical")
f = inj.synthesize_finding("SSRF", "https://t/f?url=x", "GET", param="url", payload="file:///etc/passwd",
                           verdict={"verdict": "confirmed", "provider": "file", "evidence": "root:x"})
check(f["severity"] == "high", "SSRF file read stays high")

f = inj.synthesize_finding("GraphQL introspection", "https://t/graphql", "POST",
                           verdict={"verdict": "confirmed", "evidence": "schema"})
check(f["severity"] == "medium" and f["wstg"] == "WSTG-APIT-01" and f["cwe"] == "CWE-200", "graphql introspection grounding")
f = inj.synthesize_finding("GraphQL field suggestion", "https://t/graphql", "POST",
                           verdict={"verdict": "confirmed", "evidence": "did you mean"})
check(f["severity"] == "low", "graphql suggestion low")

print(f"injection self-test PASS ({CHECKS} asserts)")
