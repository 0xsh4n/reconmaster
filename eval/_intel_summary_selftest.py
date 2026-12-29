"""Self-test for the run-level intelligence toolkit (recon.intel_summary).

Pure/deterministic — builds a synthetic results dict and checks exposure_findings
(spider "interesting" -> finding records) and build_summary (surface, severity
spread, overall risk, top findings/chains, data-driven next steps).

    python -m eval._intel_summary_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import intel_summary as intel  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ───────────────────────────── exposure_findings ─────────────────────────────
results = {
    "spider": {
        "interesting": [
            {"url": "https://t/.git/HEAD", "status": 200, "why": "exposed VCS metadata"},
            {"url": "https://t/.git/config", "status": 200, "why": "exposed VCS metadata"},
            {"url": "https://t/.env", "status": 200, "why": "environment file"},
            {"url": "https://t/swagger.json", "status": 200, "why": "API schema"},
            {"url": "https://t/graphql", "status": 403, "why": "GraphQL endpoint"},
            {"url": "https://t/.well-known/openid-configuration", "status": 200, "why": "OIDC config"},
            {"url": "https://t/about", "status": 200, "why": "nothing"},
        ],
    },
}
f = intel.exposure_findings(results)
by_title = {x["title"].split(" at ")[0]: x for x in f}

check(all(x["category"] == "Information disclosure" for x in f), "all exposures are info-disclosure")
check(all(x["source"] == "spider_surface" for x in f), "exposures tagged spider_surface")
check(all(len(x["reproduction_steps"]) >= 2 for x in f), "each has >=2 reproduction steps (report gate)")

# .git (one, deduped by path family -> both .git hits collapse to a single finding family)
git = [x for x in f if x["title"].startswith("Exposed VCS metadata")]
check(len(git) == 1, f".git deduped to one finding, got {len(git)}")
check(git[0]["severity"] == "high" and git[0]["confidence"] == "confirmed", "reachable .git = high/confirmed")

check(by_title["Exposed environment file (.env)"]["severity"] == "critical", ".env = critical")
check(by_title["Exposed environment file (.env)"]["confidence"] == "confirmed", ".env reachable = confirmed")
check(by_title["API schema exposed (Swagger)"]["severity"] == "medium", "swagger = medium")

graphql = by_title["GraphQL endpoint reachable"]
check(graphql["confidence"] == "needs-validation" and graphql["severity"] == "low",
      "gated 403 GraphQL = needs-validation/low")

oidc = by_title["OpenID configuration exposed"]
check(oidc["confidence"] == "needs-validation", "by-design OIDC never auto-confirmed")

check(not any("about" in x["endpoint"] for x in f), "benign /about produced no finding")

# ───────────────────────────── build_summary ─────────────────────────────
rich = {
    "spider": {
        "urls": ["https://t/", "https://t/a?x=1", "https://api.t/v1"],
        "forms": [{"action": "https://t/login", "method": "POST", "params": ["u", "p"]}],
        "js_files": ["https://t/app.js"],
        "api_endpoints": [{"url": "https://t/v1/users", "methods": ["GET"], "params": ["id"]}],
        "interesting": results["spider"]["interesting"],
    },
    "params": {"param_names": ["id", "x", "u", "p"]},
    "assessment": {
        "findings": [
            {"title": "SQLi in id", "severity": "critical", "endpoint": "https://t/v1/users"},
            {"title": "Reflected XSS", "severity": "medium", "endpoint": "https://t/a"},
            {"title": "Missing header", "severity": "low", "endpoint": "https://t/"},
        ],
    },
    "attack_chains": [
        {"name": "IDOR -> account takeover", "severity": "high", "confidence": "confirmed", "length": 3},
    ],
    "waf_coverage": {"vendor": "cloudflare", "blocked": 2, "endpoints": 10},
}
s = intel.build_summary(rich)

check(s["surface"]["urls"] == 3 and s["surface"]["hosts"] == 2, f"surface url/host counts: {s['surface']}")
check(s["surface"]["api_endpoints"] == 1 and s["surface"]["forms"] == 1, "surface api/forms counts")
check(s["surface"]["params"] == 4, "surface param count from params.param_names")
check(s["severity_counts"].get("critical") == 1 and s["severity_counts"].get("medium") == 1, "severity spread")
check(s["findings_total"] == 3, "findings total")
check(s["overall_risk"] == "critical", f"overall risk critical, got {s['overall_risk']}")
check(s["top_findings"][0]["severity"] == "critical", "top findings sorted most-severe first")
check(s["attack_chains_total"] == 1 and s["top_chains"][0]["name"].startswith("IDOR"), "chains surfaced")
check(s["waf"]["blocked"] == 2 and s["waf"]["vendor"] == "cloudflare", "waf coverage surfaced")
check(len(s["exposures"]) == 7, "all interesting hits listed as exposures")

steps = " ".join(s["next_steps"]).lower()
check("api endpoint" in steps or "injection_probe" in steps, "recommends exercising discovered API")
check("graphql" in steps, "recommends GraphQL testing (endpoint present)")
check(".env" in steps, "recommends handling exposed .env")
check("attack chain" in steps, "recommends validating the confirmed chain")

# live fallback: no finalized assessment, but reportable candidates present
live = {
    "candidates": [
        {"title": "SQLi", "severity": "critical", "endpoint": "https://t/u"},
        {"title": "XSS", "severity": "medium", "endpoint": "https://t/s"},
    ],
    "spider": {"urls": ["https://t/"]},
}
ls = intel.build_summary(live)
check(ls["findings_total"] == 2 and ls["overall_risk"] == "critical",
      f"live candidates feed the summary when no assessment: {ls['findings_total']}/{ls['overall_risk']}")

# overall-risk edge cases
check(intel.build_summary({})["overall_risk"] == "informational", "empty run = informational")
chain_only = {"attack_chains": [{"name": "x", "severity": "critical", "confidence": "confirmed"}]}
check(intel.build_summary(chain_only)["overall_risk"] == "critical", "confirmed critical chain = critical risk")

print(f"intel-summary self-test PASS ({CHECKS} asserts)")
