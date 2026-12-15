"""Passive reconnaissance — no packets to the target's own services.

Everything here either does DNS lookups (to resolvers, not the target) or
queries public OSINT APIs. It is safe to run against any in-scope target and
leaves no footprint on the target itself.
"""

from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from .utils import DEFAULT_UA, dedupe

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
def dns_records(host: str, timeout: float = 5.0, nameservers=None) -> dict:
    """Resolve the common record types and derive email-security posture."""
    out = {"records": {}, "email_security": {}, "errors": []}
    try:
        import dns.resolver
    except ImportError:
        out["errors"].append("dnspython not installed — DNS enumeration skipped.")
        return out

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    if nameservers:
        resolver.nameservers = nameservers

    for rtype in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(host, rtype)
            out["records"][rtype] = dedupe(
                [r.to_text().strip('"') if rtype == "TXT" else r.to_text() for r in answers]
            )
        except Exception:
            continue

    txt = out["records"].get("TXT", [])
    out["email_security"] = {
        "spf": next((t for t in txt if t.lower().startswith("v=spf1")), None),
        "dmarc": _lookup_txt(resolver, f"_dmarc.{host}", "v=dmarc1"),
        "has_spf": any(t.lower().startswith("v=spf1") for t in txt),
    }
    return out


def _lookup_txt(resolver, name: str, prefix: str):
    try:
        for r in resolver.resolve(name, "TXT"):
            val = r.to_text().strip('"')
            if val.lower().startswith(prefix):
                return val
    except Exception:
        return None
    return None


def resolve_ips(host: str) -> list[str]:
    """All A/AAAA addresses for a host via the system resolver."""
    ips = set()
    try:
        for res in socket.getaddrinfo(host, None):
            ips.add(res[4][0])
    except Exception:
        pass
    return sorted(ips)


def reverse_dns(ip: str, timeout: float = 3.0) -> str | None:
    """Bounded reverse lookup; a slow resolver must never stall an assessment."""
    result: dict[str, str | None] = {}

    def _work():
        try:
            result["ptr"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            result["ptr"] = None

    worker = threading.Thread(target=_work, name=f"rdns-{ip}", daemon=True)
    worker.start()
    worker.join(timeout)
    return result.get("ptr")


# --------------------------------------------------------------------------- #
# WHOIS
# --------------------------------------------------------------------------- #
def whois_lookup(domain: str) -> dict:
    out: dict = {"available": False, "error": None, "data": {}}
    try:
        import whois
    except ImportError:
        out["error"] = "python-whois not installed."
        return out
    try:
        w = whois.whois(domain)
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"WHOIS lookup failed: {exc}"
        return out

    def first(val):
        if isinstance(val, (list, tuple)):
            return str(val[0]) if val else None
        return str(val) if val else None

    data = {
        "registrar": first(w.registrar),
        "org": first(w.get("org") if hasattr(w, "get") else None),
        "created": first(w.creation_date),
        "expires": first(w.expiration_date),
        "updated": first(w.updated_date),
        "name_servers": dedupe([str(n).lower() for n in (w.name_servers or [])])
        if w.name_servers
        else [],
        "emails": dedupe(
            [str(e).lower() for e in (w.emails if isinstance(w.emails, list) else [w.emails])]
        )
        if w.emails
        else [],
        "country": first(w.get("country") if hasattr(w, "get") else None),
        "status": w.status if isinstance(w.status, list) else ([w.status] if w.status else []),
    }
    out["available"] = any(data.values())
    out["data"] = data
    return out


# --------------------------------------------------------------------------- #
# Certificate transparency / subdomain OSINT
# --------------------------------------------------------------------------- #
def crtsh_subdomains(registered_domain: str, timeout: float = 20.0, session=None) -> list[str]:
    """Pull observed subdomains from the crt.sh certificate-transparency log."""
    http = session or requests
    url = f"https://crt.sh/?q=%25.{registered_domain}&output=json"
    found = set()
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        if resp.status_code == 200 and resp.text.strip():
            for entry in resp.json():
                for name in (entry.get("name_value") or "").splitlines():
                    name = name.strip().lstrip("*.").lower()
                    if name.endswith(registered_domain) and "@" not in name:
                        found.add(name)
    except Exception:
        pass
    return sorted(found)


def hackertarget_subdomains(registered_domain: str, timeout: float = 15.0, session=None) -> list[str]:
    """Secondary source: HackerTarget hostsearch (CSV host,ip)."""
    http = session or requests
    url = f"https://api.hackertarget.com/hostsearch/?q={registered_domain}"
    found = set()
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        text = resp.text or ""
        if resp.status_code == 200 and "," in text and "API count" not in text:
            for line in text.splitlines():
                host = line.split(",")[0].strip().lower()
                if host.endswith(registered_domain):
                    found.add(host)
    except Exception:
        pass
    return sorted(found)


def certspotter_subdomains(registered_domain: str, timeout: float = 15.0, session=None) -> list[str]:
    """SSLMate Cert Spotter certificate-transparency issuances (free, no key)."""
    http = session or requests
    url = (f"https://api.certspotter.com/v1/issuances?domain={registered_domain}"
           "&include_subdomains=true&expand=dns_names")
    found = set()
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        if resp.status_code == 200:
            for entry in resp.json():
                for name in entry.get("dns_names", []) or []:
                    name = name.strip().lstrip("*.").lower()
                    if name.endswith(registered_domain) and "@" not in name:
                        found.add(name)
    except Exception:
        pass
    return sorted(found)


def otx_subdomains(registered_domain: str, timeout: float = 15.0, session=None) -> list[str]:
    """AlienVault OTX passive DNS (free, no key)."""
    http = session or requests
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{registered_domain}/passive_dns"
    found = set()
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        if resp.status_code == 200:
            for rec in resp.json().get("passive_dns", []) or []:
                name = (rec.get("hostname") or "").strip().lower()
                if name.endswith(registered_domain) and "@" not in name:
                    found.add(name)
    except Exception:
        pass
    return sorted(found)


def anubis_subdomains(registered_domain: str, timeout: float = 15.0, session=None) -> list[str]:
    """Anubis / jldc.me aggregated subdomain database (free, no key)."""
    http = session or requests
    url = f"https://jldc.me/anubis/subdomains/{registered_domain}"
    found = set()
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        if resp.status_code == 200:
            for name in resp.json() or []:
                name = (name or "").strip().lstrip("*.").lower()
                if name.endswith(registered_domain) and "@" not in name:
                    found.add(name)
    except Exception:
        pass
    return sorted(found)


def gather_subdomains(registered_domain: str, timeout: float = 20.0, session=None) -> dict:
    """Combine passive subdomain sources (CT logs + passive-DNS aggregators) and
    record provenance per host. Each source is best-effort — a failing one
    returns nothing and never breaks the others."""
    from concurrent.futures import ThreadPoolExecutor

    source_fns = {
        "crt.sh": crtsh_subdomains,
        "hackertarget": hackertarget_subdomains,
        "certspotter": certspotter_subdomains,
        "otx": otx_subdomains,
        "anubis": anubis_subdomains,
    }
    sources: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=len(source_fns)) as pool:
        futures = {pool.submit(fn, registered_domain, timeout, session): name
                   for name, fn in source_fns.items()}
        for fut, name in ((f, futures[f]) for f in futures):
            try:
                sources[name] = fut.result()
            except Exception:
                sources[name] = []
    provenance: dict[str, list[str]] = {}
    for src, names in sources.items():
        for name in names:
            provenance.setdefault(name, []).append(src)
    return {
        "subdomains": sorted(provenance),
        "provenance": provenance,
        "source_counts": {k: len(v) for k, v in sources.items()},
    }


# --------------------------------------------------------------------------- #
# ASN / GeoIP
# --------------------------------------------------------------------------- #
def asn_geo(ip: str, timeout: float = 10.0, session=None) -> dict:
    """Free ASN + geolocation lookup via ip-api.com (no key, 45 req/min)."""
    http = session or requests
    url = (
        f"http://ip-api.com/json/{ip}"
        "?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,hosting,query"
    )
    try:
        resp = http.get(url, timeout=timeout, headers={"User-Agent": DEFAULT_UA})
        data = resp.json()
        if data.get("status") == "success":
            return {
                "ip": data.get("query"),
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "asn": data.get("as"),
                "asname": data.get("asname"),
                "reverse": data.get("reverse"),
                "hosting": data.get("hosting"),
            }
    except Exception:
        pass
    return {"ip": ip, "error": "lookup failed"}


def enrich_ips(ips: list[str], timeout: float = 10.0, session=None) -> dict:
    out = {}
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(ips)))) as pool:
        futures = {pool.submit(asn_geo, ip, timeout, session): ip for ip in ips}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                out[ip] = fut.result()
                out[ip]["reverse_dns"] = reverse_dns(ip)
            except Exception:
                out[ip] = {"ip": ip, "error": "lookup failed"}
    return out
