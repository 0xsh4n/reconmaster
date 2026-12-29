"""Run-level intelligence toolkit.

Two pure, deterministic analyses over the assembled ``results`` dict (no network,
no model):

* :func:`exposure_findings` — turn the master spider's ``interesting`` hits
  (exposed ``.git`` / ``.env`` / actuator / Swagger / GraphQL …) into finding
  records so real exposure gets reported and tested, not just logged.
* :func:`build_summary` — a single intelligence digest of the whole run: attack
  surface, severity spread, top findings and attack chains, WAF coverage,
  exposures, an overall-risk verdict, and concrete, data-driven next steps.

Both are side-effect free so the engine can call them at finalize and the export
layer surfaces the result verbatim.
"""

from __future__ import annotations

from urllib.parse import urlsplit

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# marker-in-URL -> (title, severity, by_design, description, remediation)
_EXPOSURE_RULES: dict[str, tuple] = {
    "/.git/": ("Exposed VCS metadata (.git)", "high", False,
               "A reachable .git directory lets an attacker reconstruct server-side source.",
               "Block dotfiles at the web server; never deploy the .git directory."),
    "/.env": ("Exposed environment file (.env)", "critical", False,
              "A reachable .env commonly leaks database URIs, API keys and secrets.",
              "Remove .env from the web root and rotate every exposed secret."),
    "swagger": ("API schema exposed (Swagger)", "medium", False,
                "A public Swagger/OpenAPI document discloses the full API surface.",
                "Require auth for schema docs, or serve them only in non-production."),
    "openapi": ("API schema exposed (OpenAPI)", "medium", False,
                "A public OpenAPI document discloses the full API surface.",
                "Require auth for schema docs, or serve them only in non-production."),
    "api-docs": ("API schema exposed (api-docs)", "medium", False,
                 "A public api-docs endpoint discloses the full API surface.",
                 "Require auth for schema docs, or serve them only in non-production."),
    "/graphql": ("GraphQL endpoint reachable", "low", False,
                 "A reachable GraphQL endpoint may allow schema introspection and field abuse.",
                 "Disable introspection in production and run injection_probe against it."),
    "/actuator": ("Spring Boot actuator exposed", "high", False,
                  "Actuator endpoints can leak environment, mappings and heap dumps.",
                  "Secure actuator with auth or disable the sensitive endpoints."),
    "/phpinfo": ("phpinfo() exposed", "medium", False,
                 "phpinfo() reveals server paths, modules and configuration.",
                 "Remove phpinfo pages from production."),
    "/metrics": ("Metrics endpoint exposed", "low", False,
                 "A public metrics endpoint can leak internal operational detail.",
                 "Restrict metrics to internal networks or require auth."),
    "/.well-known/openid": ("OpenID configuration exposed", "info", True,
                            "The OpenID discovery document is public by design; noted for context.",
                            "No action required unless it reveals non-public issuers."),
}


def exposure_findings(results: dict) -> list[dict]:
    """Convert the spider's ``interesting`` hits into finding dicts.

    A hit returning < 400 is treated as confirmed (directly reachable); a
    gated 401/403, or a by-design endpoint, becomes needs-validation. The shape
    matches what ``_upsert_surface_candidate`` expects, so confirmed exposures
    clear the report gate (evidence + >= 2 reproduction steps)."""
    # One finding per exposure class (title); a later reachable hit upgrades an
    # earlier gated one, so /.git/HEAD and /.git/config collapse to a single
    # "Exposed VCS metadata" finding scored on the strongest evidence.
    by_title: dict[str, dict] = {}
    hits = (results.get("spider") or {}).get("interesting") or []
    for hit in hits:
        url = str(hit.get("url") or "")
        if not url:
            continue
        low = url.lower()
        rule = next((r for m, r in _EXPOSURE_RULES.items() if m in low), None)
        if not rule:
            continue
        title, sev, by_design, desc, rem = rule
        try:
            status = int(hit.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        reachable = 0 < status < 400 and not by_design
        why = hit.get("why") or title
        finding = {
            "category": "Information disclosure",
            "title": f"{title} at {urlsplit(url).path or url}",
            "severity": sev if reachable else "low",
            "confidence": "confirmed" if reachable else "needs-validation",
            "state": "confirmed" if reachable else "needs_manual_verification",
            "endpoint": url, "url": url, "method": "GET",
            "validation_method": "direct GET of a sensitive path",
            "evidence": f"GET {url} returned HTTP {status} — {why}.",
            "request_evidence": f"GET {url}",
            "response_evidence": f"HTTP {status}",
            "reproduction_steps": [f"Request GET {url}.",
                                   f"Observe HTTP {status} ({why})."],
            "description": desc,
            "remediation": rem,
            "source": "spider_surface",
        }
        prev = by_title.get(title)
        # keep the first, but let a reachable hit replace a gated/by-design one
        if prev is None or (reachable and prev.get("confidence") != "confirmed"):
            by_title[title] = finding
    return list(by_title.values())


def _overall_risk(sev_counts: dict, chains: list) -> str:
    if sev_counts.get("critical") or any(
            c.get("severity") == "critical" and c.get("confidence") == "confirmed" for c in chains):
        return "critical"
    if sev_counts.get("high") or any(c.get("severity") == "high" for c in chains):
        return "high"
    if sev_counts.get("medium"):
        return "medium"
    if sev_counts.get("low") or sev_counts.get("info"):
        return "low"
    return "informational"


def _recommend(spider: dict, params: dict, findings: list, chains: list, waf: dict) -> list[str]:
    steps: list[str] = []
    interesting_urls = " ".join((h.get("url") or "").lower() for h in (spider.get("interesting") or []))
    api_n = len(spider.get("api_endpoints") or [])
    if api_n or "swagger" in interesting_urls or "openapi" in interesting_urls or "api-docs" in interesting_urls:
        steps.append(f"Exercise the {api_n or 'discovered'} API endpoint(s) with injection_probe and "
                     "authz_idor (cross-identity object access).")
    if "/graphql" in interesting_urls:
        steps.append("Run GraphQL introspection and injection_probe against the exposed /graphql endpoint.")
    if "/.env" in interesting_urls:
        steps.append("Retrieve the exposed .env, extract any credentials/keys, and treat them as compromised.")
    if "/.git/" in interesting_urls:
        steps.append("Dump the exposed .git directory and review recovered source for secrets and logic flaws.")
    if "/actuator" in interesting_urls:
        steps.append("Enumerate Spring Boot actuator endpoints (env, heapdump, mappings) for secrets.")
    confirmed_chains = [c for c in chains if c.get("confidence") == "confirmed"]
    if confirmed_chains:
        steps.append(f"Validate and demonstrate the top attack chain: {confirmed_chains[0].get('name', 'n/a')}.")
    if (waf or {}).get("blocked"):
        steps.append("Re-test WAF-inconclusive endpoints with payload evasion before concluding they are safe.")
    pnames = len((params or {}).get("param_names") or [])
    if pnames and not findings:
        steps.append(f"No confirmed findings yet — fuzz the {pnames} discovered parameter name(s) across endpoints.")
    return steps[:8]


def build_summary(results: dict) -> dict:
    """A single intelligence digest of the whole run (pure, data-driven)."""
    spider = results.get("spider") or {}
    params = results.get("params") or {}
    assessment = results.get("assessment") or {}
    # Prefer the finalized assessment findings; fall back to live reportable
    # candidates so the summary is meaningful mid-run (the live snapshot path).
    findings = assessment.get("findings") or results.get("candidates") or []
    chains = results.get("attack_chains") or assessment.get("attack_chains") or []
    waf = results.get("waf_coverage") or {}

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    urls = spider.get("urls") or []
    hosts = {urlsplit(u).netloc.lower() for u in urls if u}
    surface = {
        "urls": len(urls),
        "hosts": len(hosts),
        "forms": len(spider.get("forms") or []),
        "js_files": len(spider.get("js_files") or []),
        "api_endpoints": len(spider.get("api_endpoints") or []),
        "params": len(params.get("param_names") or []),
        "interesting": len(spider.get("interesting") or []),
    }

    top_findings = [
        {"title": f.get("title", ""), "severity": f.get("severity", "info"),
         "endpoint": f.get("endpoint") or f.get("url", "")}
        for f in sorted(findings, key=lambda x: SEV_ORDER.get(str(x.get("severity")).lower(), 9))[:5]
    ]
    top_chains = [
        {"name": c.get("name", ""), "severity": c.get("severity", ""),
         "confidence": c.get("confidence", ""), "length": c.get("length")}
        for c in chains[:5]
    ]
    exposures = [{"url": h.get("url", ""), "why": h.get("why", ""), "status": h.get("status")}
                 for h in (spider.get("interesting") or [])]

    return {
        "overall_risk": _overall_risk(sev_counts, chains),
        "surface": surface,
        "severity_counts": sev_counts,
        "findings_total": len(findings),
        "top_findings": top_findings,
        "attack_chains_total": len(chains),
        "top_chains": top_chains,
        "exposures": exposures,
        "waf": {"blocked": (waf or {}).get("blocked", 0),
                "vendor": (waf or {}).get("vendor", ""),
                "endpoints": (waf or {}).get("endpoints", 0)},
        "next_steps": _recommend(spider, params, findings, chains, waf),
    }
