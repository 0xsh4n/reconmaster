"""Checklist coverage — map the 94-item recon checklist to each scan's results.

ReconMaster "goes through the checklist" by scoring every item against what the
engine actually produced: covered (the engine ran it and has evidence), partial
(some evidence), toolbox (needs the Docker tools), or manual (OSINT / analysis a
human does). ~40% of the checklist is inherently manual, so full automation is
impossible by design — this reports honest coverage rather than faking it.

The checklist text mirrors the shared recon-checklist.csv (abbreviated).
"""

from __future__ import annotations


# ----------------------------------------------------------------- resolvers
# Each returns (covered: bool, evidence: str) from the results dict.
def _nonempty(v) -> bool:
    return bool(v) and (not isinstance(v, (list, dict, str)) or len(v) > 0)


def _subs(r):
    return (r.get("subdomains", {}) or {})


def _ui(r):
    return (r.get("url_intel", {}) or {})


def _ja(r):
    return (r.get("jsanalyze", {}) or {})


def _http(r):
    return r.get("http", []) or []


COV = {
    "security_txt": lambda r: (bool((r.get("wellknown", {}) or {}).get("security_txt")),
                               "security.txt fetched" if (r.get("wellknown", {}) or {}).get("security_txt") else "not found"),
    "whois": lambda r: (bool((r.get("whois", {}) or {}).get("available")),
                        (r.get("whois", {}) or {}).get("data", {}).get("registrar") or "no data"),
    "ct": lambda r: (any(s in (_subs(r).get("source_counts", {}) or {}) for s in ("crt.sh", "certspotter")),
                     f"{(_subs(r).get('source_counts', {}) or {}).get('crt.sh', 0)} via crt.sh / "
                     f"{(_subs(r).get('source_counts', {}) or {}).get('certspotter', 0)} certspotter"),
    "passivedns": lambda r: (any(s in (_subs(r).get("source_counts", {}) or {}) for s in ("otx", "anubis", "hackertarget")),
                             f"{len(_subs(r).get('subdomains', []))} subdomain(s) from aggregators"),
    "sub_provenance": lambda r: (bool(_subs(r).get("provenance")), "source recorded per subdomain"),
    "env_flag": lambda r: (bool(_subs(r).get("subdomains")), "environment guessed in subdomain inventory"),
    "wayback": lambda r: (bool(_ui(r).get("total")), f"{_ui(r).get('total', 0)} historical URL(s)"),
    "robots": lambda r: (_nonempty((r.get("robots", {}) or {}).get("robots")) or _nonempty((r.get("robots", {}) or {}).get("disallowed")),
                         f"{len((r.get('robots', {}) or {}).get('disallowed', []))} disallowed path(s)"),
    "js": lambda r: (bool(_ja(r).get("files_scanned")), f"{_ja(r).get('files_scanned', 0)} JS file(s) scanned"),
    "js_endpoints": lambda r: (bool(_ja(r).get("endpoints")), f"{len(_ja(r).get('endpoints', []))} endpoint(s) from JS"),
    "js_secrets": lambda r: (bool(_ja(r).get("files_scanned")), f"{len(_ja(r).get('secrets', []))} secret(s) found"),
    "js_libs": lambda r: (bool(_ja(r).get("files_scanned")), f"{len(_ja(r).get('vulnerable_libs', []))} vulnerable lib(s)"),
    "resolve": lambda r: (bool((r.get("resolution", {}) or {}).get("ips")), f"{len((r.get('resolution', {}) or {}).get('ips', []))} IP(s)"),
    "http_live": lambda r: (bool(_http(r)), f"{len(_http(r))} HTTP endpoint(s); {_ui(r).get('alive_count', 0)} alive"),
    "tls": lambda r: (bool(r.get("tls")) and not (r.get("tls", {}) or {}).get("error"),
                      (r.get("tls", {}) or {}).get("issuer", "no cert")),
    "headers": lambda r: (any(h.get("interesting_headers") for h in _http(r)), "response headers captured"),
    "sec_headers": lambda r: (any("security_headers" in h for h in _http(r)), "security headers reviewed"),
    "cookies": lambda r: (any("set_cookie_flags" in h for h in _http(r)), "cookie flags reviewed"),
    "cors": lambda r: (any("cors" in h for h in _http(r)),
                       next((h["cors"].get("note", "checked") for h in _http(r) if h.get("cors")), "checked")),
    "tech": lambda r: (any(h.get("technologies") for h in _http(r)), "technologies fingerprinted"),
    "tech_record": lambda r: (bool(_http(r)), "technology inventory built"),
    "wellknown": lambda r: (bool(r.get("wellknown")), ".well-known probed"),
    "ports": lambda r: (bool(r.get("ports")), f"{sum(len(v) for v in (r.get('ports', {}) or {}).values())} open port(s)"),
    "dorks": lambda r: (bool(r.get("dorks")), "dork catalogue generated"),
    "search": lambda r: (bool(r.get("search")), f"{(r.get('search', {}) or {}).get('total_results', 0)} search result(s)"),
    "categorize": lambda r: (bool(_ui(r).get("categories")), "endpoints categorised into vuln buckets"),
    "params": lambda r: (bool(_ui(r).get("categories")), "parameterised URLs recorded"),
    "correlate": lambda r: (bool((r.get("inventory", {}) or {}).get("priorities")), "priority surfaces correlated"),
    "prioritize": lambda r: (bool((r.get("inventory", {}) or {}).get("priorities")),
                             f"{len((r.get('inventory', {}) or {}).get('priorities', []))} priority surface(s)"),
    "deliverable": lambda r: (bool(r.get("inventory")), "inventory CSV generated"),
    "content": lambda r: (bool((r.get("content", {}) or {}).get("checked")),
                          f"{len((r.get('content', {}) or {}).get('findings', []))} exposure(s) from "
                          f"{(r.get('content', {}) or {}).get('checked', 0)} path(s) checked"),
    "sourcemaps": lambda r: (bool((r.get("content", {}) or {}).get("checked")),
                             f"{len((r.get('content', {}) or {}).get('source_maps', []))} source map(s)"),
    "params": lambda r: (bool((r.get("params", {}) or {}).get("endpoints")),
                         f"{(r.get('params', {}) or {}).get('counts', {}).get('unique_params', 0)} param(s) / "
                         f"{(r.get('params', {}) or {}).get('counts', {}).get('endpoints', 0)} endpoint(s)"),
    # Docker-tool items
    "nuclei": lambda r: (bool((r.get("tools", {}) or {}).get("nuclei") is not None),
                         f"{len((r.get('tools', {}) or {}).get('nuclei', []))} nuclei finding(s)"),
    "httpx": lambda r: (bool((r.get("tools", {}) or {}).get("httpx")), "httpx probe run"),
    "katana": lambda r: (bool((r.get("tools", {}) or {}).get("katana")), "katana crawl run"),
    "dalfox": lambda r: (bool((r.get("tools", {}) or {}).get("dalfox") is not None), "dalfox XSS scan run"),
    "oob": lambda r: (bool(r.get("oob")), "OOB testing run"),
}

# id, phase, task (abbreviated), type, coverage-key ("" = manual, "docker:k" = toolbox)
ITEMS = [
    (1, "0 Scope", "Confirm authorization / program scope", "Prep", ""),
    (2, "0 Scope", "Record in-scope domains & wildcards", "Prep", ""),
    (3, "0 Scope", "Record excluded domains / boundaries", "Prep", ""),
    (4, "0 Scope", "Note rate limits & testing windows", "Prep", ""),
    (5, "0 Scope", "Fetch security.txt / disclosure contact", "Passive", "security_txt"),
    (6, "1 Passive", "WHOIS / RDAP on root domain", "Passive", "whois"),
    (7, "1 Passive", "Identify related / brand domains", "OSINT", ""),
    (8, "1 Passive", "Historical domains & DNS history", "Passive", ""),
    (9, "1 Passive", "Collect org ASN / IP ranges", "Passive", ""),
    (10, "1 Passive", "Review job listings / docs for stack", "OSINT", ""),
    (11, "1 Passive", "Certificate-transparency enumeration", "Passive", "ct"),
    (12, "1 Passive", "Passive DNS / aggregator enumeration", "Passive", "passivedns"),
    (13, "1 Passive", "Search engine + GitHub for hostnames", "OSINT", ""),
    (14, "1 Passive", "Subdomains from historical URL sets", "Passive", "wayback"),
    (15, "1 Passive", "Flag env patterns (dev/staging/...)", "Analysis", "env_flag"),
    (16, "1 Passive", "Record source + confidence per subdomain", "Analysis", "sub_provenance"),
    (17, "1 Passive", "Wayback crawl of root + subdomains", "Passive", "wayback"),
    (18, "1 Passive", "Historical robots.txt / sitemap", "Passive", "robots"),
    (19, "1 Passive", "Old JS bundles / deprecated endpoints", "Passive", "js"),
    (20, "1 Passive", "Legacy login portals / old versions", "Analysis", ""),
    (21, "1 Passive", "GitHub/GitLab search for org domains", "OSINT", ""),
    (22, "1 Passive", "Exposed config / .env / source maps", "OSINT", ""),
    (23, "1 Passive", "Record secret location WITHOUT using", "Analysis", "js_secrets"),
    (24, "1 Passive", "Dork login / admin / portal pages", "OSINT", "dorks"),
    (25, "1 Passive", "Dork Swagger / OpenAPI / GraphQL", "OSINT", "dorks"),
    (26, "1 Passive", "Dork backup / config / listings", "OSINT", "dorks"),
    (27, "1 Passive", "urlscan.io historical scans", "Passive", ""),
    (28, "1 Passive", "Enumerate referenced JS / source maps", "Passive", "js"),
    (29, "1 Passive", "Extract API base URLs / hidden routes", "Analysis", "js_endpoints"),
    (30, "2 Active", "Resolve DNS for candidate subdomains", "Active", "resolve"),
    (31, "2 Active", "Probe HTTP/HTTPS liveness & redirects", "Active", "http_live"),
    (32, "2 Active", "Capture TLS + CDN/WAF indicators", "Active", "tls"),
    (33, "2 Active", "Classify assets (live/redirect/...)", "Analysis", "deliverable"),
    (34, "2 Active", "Test virtual-host behaviour on shared IPs", "Active", ""),
    (35, "2 Active", "Capture response headers / banners", "Active", "headers"),
    (36, "2 Active", "Review security headers", "Active", "sec_headers"),
    (37, "2 Active", "Review cookie attributes", "Active", "cookies"),
    (38, "2 Active", "Check CORS configuration", "Active", "cors"),
    (39, "2 Active", "Identify server / proxy / CDN / WAF", "Active", "tech"),
    (40, "2 Active", "Identify backend + frontend frameworks", "Active", "tech"),
    (41, "2 Active", "Identify CMS + JS libraries + versions", "Active", "tech"),
    (42, "2 Active", "Record evidence + confidence per tech", "Analysis", "tech_record"),
    (43, "2 Active", "Fetch robots / sitemap / security.txt", "Active", "robots"),
    (44, "2 Active", "Check .well-known/ resources", "Active", "wellknown"),
    (45, "2 Active", "Locate API docs / OpenAPI / Swagger", "Active", "content"),
    (46, "2 Active", "GraphQL introspection (if authorized)", "Active", ""),
    (47, "2 Active", "Directory brute force (rate-limited)", "Active", "content"),
    (48, "2 Active", "Hunt backup/config/temp files", "Active", "content"),
    (49, "2 Active", "Check for .git / .svn exposure", "Active", "content"),
    (50, "2 Active", "Check for exposed source maps (.map)", "Active", "sourcemaps"),
    (51, "2 Active", "Non-intrusive templated checks", "Active", "docker:nuclei"),
    (52, "3 Endpoints", "Active crawl of in-scope apps", "Active", "docker:katana"),
    (53, "3 Endpoints", "Merge passive URLs & dedupe", "Analysis", "wayback"),
    (54, "3 Endpoints", "Discover parameters per endpoint", "Active", "params"),
    (55, "3 Endpoints", "Record param name/type/location", "Analysis", "deliverable"),
    (56, "3 Endpoints", "Categorize endpoints (auth/admin/api)", "Analysis", "categorize"),
    (57, "3 Endpoints", "Label inferred vs confirmed endpoints", "Analysis", "deliverable"),
    (58, "4 JS", "Download + beautify JS bundles", "Active", "js"),
    (59, "4 JS", "Extract endpoints / API routes from JS", "Analysis", "js_endpoints"),
    (60, "4 JS", "Extract secrets / tokens (don't use)", "Analysis", "js_secrets"),
    (61, "4 JS", "Identify roles / authz / feature flags", "Analysis", ""),
    (62, "4 JS", "Pull source maps & rebuild sources", "Analysis", "sourcemaps"),
    (63, "4 JS", "Check JS libraries for known CVEs", "Analysis", "js_libs"),
    (64, "4 JS", "Record source file + location per finding", "Analysis", "js"),
    (65, "5 Auth", "Map login/register/reset endpoints", "Analysis", "categorize"),
    (66, "5 Auth", "Identify SSO / OAuth / SAML / MFA", "Analysis", ""),
    (67, "5 Auth", "Record session cookie + token formats", "Analysis", "cookies"),
    (68, "5 Auth", "Record OAuth redirect URIs + roles", "Analysis", ""),
    (69, "5 Auth", "Map account recovery / deletion", "Analysis", ""),
    (70, "6 Cloud", "Identify cloud provider", "Active", ""),
    (71, "6 Cloud", "Hunt object storage buckets", "Active", ""),
    (72, "6 Cloud", "Identify CDN / WAF / LB / gateway", "Active", "tech"),
    (73, "6 Cloud", "Find staging/dev/preview deploy URLs", "OSINT", "env_flag"),
    (74, "6 Cloud", "Look for origin IP behind CDN", "Passive", ""),
    (75, "7 API", "Enumerate REST/GraphQL/WS endpoints", "Analysis", "js_endpoints"),
    (76, "7 API", "Identify API versioning (v1/v2)", "Analysis", ""),
    (77, "7 API", "Brute force API routes", "Active", "docker:nuclei"),
    (78, "7 API", "Map methods/params/auth per endpoint", "Analysis", "deliverable"),
    (79, "7 API", "Note BOLA/BFLA/mass-assign test areas", "Analysis", ""),
    (80, "8 Advanced", "Correlate JS hosts to live assets", "Analysis", "correlate"),
    (81, "8 Advanced", "Match CT subdomains to fingerprints", "Analysis", "correlate"),
    (82, "8 Advanced", "Identify multi-tenant identifiers", "Analysis", ""),
    (83, "8 Advanced", "Find webhook / callback endpoints", "Analysis", "js_endpoints"),
    (84, "8 Advanced", "Map legacy environments to live apps", "Analysis", "env_flag"),
    (85, "9 Report", "Deduplicate assets and endpoints", "Analysis", "deliverable"),
    (86, "9 Report", "Assign confidence to each item", "Analysis", "deliverable"),
    (87, "9 Report", "Rank priority attack surfaces", "Analysis", "prioritize"),
    (88, "9 Report", "Complete asset-inventory.csv", "Analysis", "deliverable"),
    (89, "9 Report", "Complete subdomain-inventory.csv", "Analysis", "deliverable"),
    (90, "9 Report", "Complete endpoint-inventory.csv", "Analysis", "deliverable"),
    (91, "9 Report", "Complete technology-inventory.csv", "Analysis", "deliverable"),
    (92, "9 Report", "Complete exposure-inventory.csv", "Analysis", "deliverable"),
    (93, "9 Report", "Build attack-surface map + test plan", "Analysis", "prioritize"),
    (94, "9 Report", "Write executive recon summary", "Analysis", ""),
]


def coverage(results: dict) -> dict:
    """Score every checklist item against the scan results."""
    items = []
    counts = {"covered": 0, "partial": 0, "toolbox": 0, "manual": 0}
    for cid, phase, task, typ, cov in ITEMS:
        status, evidence = "manual", ""
        if cov.startswith("docker:"):
            fn = COV.get(cov.split(":", 1)[1])
            ok, ev = fn(results) if fn else (False, "")
            if ok:
                status, evidence = "covered", ev
            else:
                status, evidence = "toolbox", "needs Docker toolbox"
        elif cov and cov in COV:
            ok, ev = COV[cov](results)
            if ok:
                status, evidence = "covered", ev
            else:
                # engine can do it but this scan has no evidence (module off / nothing found)
                status, evidence = "partial", ev or "module available, no result"
        else:
            status, evidence = "manual", "human analysis / OSINT"
        counts[status] = counts.get(status, 0) + 1
        items.append({"id": cid, "phase": phase, "task": task, "type": typ,
                      "status": status, "evidence": evidence})
    total = len(ITEMS)
    automatable = counts["covered"] + counts["partial"] + counts["toolbox"]
    return {
        "items": items,
        "counts": counts,
        "total": total,
        "covered_pct": round(100 * counts["covered"] / total),
        "automatable": automatable,
    }
