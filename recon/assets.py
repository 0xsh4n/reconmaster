"""Per-asset consolidation for the dedicated asset pages (PROMPT 07).

The scan results spread what is known about a host across many sections (DNS,
ports, HTTP probes, TLS, URL intel, params, findings, exposures). ``asset_index``
lists every distinct asset with a one-line summary; ``profile`` gathers everything
about one asset into a single structure the UI renders as a detail page.

No new probing — this only reorganises data already collected.
"""

from __future__ import annotations

from urllib.parse import urlparse


def _host(url: str) -> str:
    u = url or ""
    if not u:
        return ""
    if "://" not in u:
        u = "//" + u
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def _is_ip_kind(results: dict) -> bool:
    return results.get("kind") in ("ipv4", "ipv6")


def _finding_owner(f: dict) -> str:
    """Which asset a finding belongs to: the endpoint's host if it has one (the
    precise locator), else the finding's asset field (always the scan target)."""
    return _host(f.get("endpoint")) or (f.get("asset", "") or "").strip().lower()


def asset_index(results: dict) -> list[dict]:
    """Every distinct asset (target, subdomains, probed hosts, IPs) + a summary."""
    assets: dict[str, dict] = {}

    def ensure(name: str, kind: str) -> dict | None:
        name = (name or "").strip().lower()
        if not name:
            return None
        a = assets.get(name)
        if not a:
            a = {"name": name, "type": kind, "ips": [], "http": 0,
                 "ports": 0, "findings": 0, "status": None}
            assets[name] = a
        elif a["type"] in ("host", "subdomain") and kind == "domain":
            a["type"] = kind
        return a

    target = results.get("target", "")
    ensure(target, "ip" if _is_ip_kind(results) else "domain")

    for s in (results.get("subdomains", {}) or {}).get("subdomains", []) or []:
        ensure(s, "subdomain")

    for ip in (results.get("ports", {}) or {}).keys():
        a = ensure(ip, "ip")
        if a:
            a["ports"] = len(results["ports"].get(ip) or [])

    tgt = assets.get((target or "").lower())
    if tgt:
        tgt["ips"] = list((results.get("resolution", {}) or {}).get("ips", []) or [])

    for h in results.get("http", []) or []:
        host = _host(h.get("final_url") or h.get("url"))
        a = ensure(host, "host")
        if a:
            a["http"] += 1
            if a["status"] is None and not h.get("error"):
                a["status"] = h.get("status")

    for f in (results.get("assessment", {}) or {}).get("findings", []) or []:
        a = ensure(_finding_owner(f), "host")
        if a:
            a["findings"] += 1

    return sorted(assets.values(),
                  key=lambda a: (-a["findings"], -a["http"], -a["ports"], a["name"]))


def profile(results: dict, name: str) -> dict:
    """Everything known about one asset, consolidated for a detail page."""
    name = (name or "").strip().lower()
    kind = "ip" if _host_is_ip(name) else (
        "domain" if name == (results.get("target", "") or "").lower() else "subdomain")

    # IPs: the asset itself if it is an IP, else the target's resolved IPs.
    if kind == "ip":
        ips = [name]
    elif name == (results.get("target", "") or "").lower():
        ips = list((results.get("resolution", {}) or {}).get("ips", []) or [])
    else:
        ips = []

    ports = []
    pmap = results.get("ports", {}) or {}
    for ip in ([name] if kind == "ip" else ips):
        for p in pmap.get(ip, []) or []:
            ports.append({**p, "ip": ip})

    http = [h for h in (results.get("http", []) or [])
            if _host(h.get("final_url") or h.get("url")) == name]

    tls = results.get("tls", {}) or {}
    tls_out = tls if (tls and (tls.get("host", "") or "").lower() == name) else None

    subs = results.get("subdomains", {}) or {}
    sources = (subs.get("provenance", {}) or {}).get(name, [])

    endpoints = [e for e in ((results.get("params", {}) or {}).get("endpoints", []) or [])
                 if (e.get("host", "") or "").lower() == name]
    param_names = sorted({p for e in endpoints for p in (e.get("params") or [])})

    findings = [f for f in ((results.get("assessment", {}) or {}).get("findings", []) or [])
                if _finding_owner(f) == name]

    exposures = [c for c in ((results.get("content", {}) or {}).get("findings", []) or [])
                 if _host(c.get("url")) == name]

    sev_counts: dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    return {
        "name": name, "type": kind, "ips": ips, "ports": ports,
        "http": http, "tls": tls_out, "subdomain_sources": sources,
        "endpoints": endpoints, "param_names": param_names,
        "findings": findings, "exposures": exposures,
        "severity_counts": sev_counts,
        "found": bool(ips or ports or http or tls_out or endpoints or findings or exposures),
    }


def _host_is_ip(name: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False
