"""Workflows — named presets that switch recon modules on or off.

A workflow is just a set of enabled modules plus defaults. The UI exposes the
presets and also lets the user flip individual modules ("custom"), giving full
control over what each scan does. Docker-backed modules only run when the
toolbox container is up; otherwise the engine logs it and skips them.
"""

from __future__ import annotations

# Canonical module list, in run order. "label" drives the UI checkboxes.
MODULES = [
    ("dns", "DNS records", "passive", "A/AAAA/MX/NS/TXT + SPF/DMARC"),
    ("whois", "WHOIS", "passive", "registrar, dates, name servers"),
    ("subdomains", "Subdomain OSINT", "passive", "crt.sh, certspotter, OTX, anubis, HackerTarget"),
    ("geo", "ASN / GeoIP", "passive", "hosting org, ASN, location"),
    ("ports", "Port scan", "active", "TCP connect scan of common ports"),
    ("http", "HTTP fingerprint", "active", "status, tech, security headers"),
    ("tls", "TLS certificate", "active", "issuer, validity, SAN"),
    ("robots", "robots.txt", "active", "disallowed paths, sitemaps"),
    ("content", "Content discovery", "active",
     "curated sensitive files / backups / .git / source maps (opt-in, rate-limited)"),
    ("search", "Search-engine OSINT", "osint", "runs DuckDuckGo dork queries"),
    ("dorks", "Google dorks", "osint", "categorised search catalogue"),
    ("spider", "Spider crawl", "urls",
     "scope-aware crawl for paths, forms, parameters and JS files"),
    ("url_intel", "URL intel + vuln buckets", "urls",
     "wayback URLs → alive → sqli/xss/redirect/ssti/ssrf/lfi buckets + admin/JS"),
    ("jsanalyze", "JS analyzer", "urls",
     "fetch JS files → secrets (keys/tokens/JWTs) + extracted endpoints"),
    ("pd_subfinder", "subfinder", "docker", "ProjectDiscovery subdomain enum"),
    ("pd_httpx", "httpx", "docker", "fast alive + tech probing"),
    ("pd_katana", "katana", "docker", "JS-aware crawl for URLs"),
    ("nuclei", "nuclei", "docker", "template-based vuln scan"),
    ("subcracker", "subcracker", "docker", "0xsh4n brute/mutation enum"),
    ("dalfox", "dalfox XSS", "docker", "active XSS scan of the XSS-param URLs"),
    ("oob", "OOB testing (interactsh)", "docker",
     "blind SSRF/SQLi via out-of-band callbacks"),
    ("ai", "AI analysis", "ai", "summary + recommended next steps"),
]
MODULE_KEYS = [m[0] for m in MODULES]
ACTIVE_MODULES = {"ports", "http", "tls", "robots", "content", "spider", "url_intel",
                  "jsanalyze", "pd_httpx", "pd_katana", "nuclei", "subcracker", "dalfox", "oob"}
DOCKER_MODULES = {"pd_subfinder", "pd_httpx", "pd_katana", "nuclei", "subcracker",
                  "dalfox", "oob"}

WORKFLOWS = {
    "passive": {
        "label": "Passive OSINT",
        "description": "No packets to the target — DNS, WHOIS, cert transparency, ASN, search, dorks, AI.",
        "modules": ["dns", "whois", "subdomains", "geo", "search", "dorks", "ai"],
    },
    "quick": {
        "label": "Quick triage",
        "description": "Fast look: resolve, ports, HTTP/TLS fingerprint, dorks, AI.",
        "modules": ["dns", "geo", "ports", "http", "tls", "dorks", "ai"],
    },
    "full": {
        "label": "Full recon",
        "description": "All built-in modules (no Docker): passive + active + search + URL intel + JS analyzer + AI.",
        "modules": ["dns", "whois", "subdomains", "geo", "ports", "http", "tls",
                    "robots", "content", "search", "dorks", "spider", "url_intel",
                    "jsanalyze", "ai"],
    },
    "bugbounty": {
        "label": "Bug bounty (Docker)",
        "description": "Everything, incl. the Docker tools: subfinder, httpx, katana, nuclei, subcracker.",
        "modules": list(MODULE_KEYS),
    },
    "custom": {
        "label": "Custom",
        "description": "Pick exactly which modules run.",
        "modules": list(MODULE_KEYS),
    },
}
DEFAULT_WORKFLOW = "full"


def resolve_modules(workflow: str, overrides: dict | None = None) -> dict:
    """Return {module_key: bool}. ``overrides`` (from the UI) wins when present."""
    wf = WORKFLOWS.get(workflow, WORKFLOWS[DEFAULT_WORKFLOW])
    enabled = {k: (k in wf["modules"]) for k in MODULE_KEYS}
    if overrides:
        for k in MODULE_KEYS:
            if k in overrides:
                enabled[k] = bool(overrides[k])
    return enabled


def meta() -> dict:
    """UI-friendly description of workflows + modules."""
    return {
        "workflows": {
            name: {"label": w["label"], "description": w["description"],
                   "modules": w["modules"]}
            for name, w in WORKFLOWS.items()
        },
        "modules": [
            {"key": k, "label": lbl, "group": grp, "hint": hint,
             "docker": k in DOCKER_MODULES}
            for k, lbl, grp, hint in MODULES
        ],
        "default": DEFAULT_WORKFLOW,
        "active_modules": sorted(ACTIVE_MODULES),
        "docker_modules": sorted(DOCKER_MODULES),
    }
