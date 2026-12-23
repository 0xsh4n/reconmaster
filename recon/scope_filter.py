"""Reusable authorization-scope filtering.

The autonomous engine keeps its own strict :class:`~recon.autonomous_engine.ScopeGuard`
for execution control. Every other surface that can surface an asset — standard
scans, the spider, the interception proxy and the finding pipeline — needs the
same boundaries without importing the whole autonomous engine. This module is
that small, dependency-free filter.

It understands:

  * the scan targets the operator typed (hosts, IPs, CIDRs, URLs),
  * an imported HackerOne / Bugcrowd program scope (``in_scope`` /
    ``out_of_scope`` entries, wildcards and path prefixes),
  * explicit excluded assets,
  * a private/internal-range guard.

``is_in_scope`` is deliberately conservative: anything that cannot be attributed
to an authorized host is refused when a published program scope exists, and
third-party hosts are always refused for domain targets.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from .utils import Target, allows_subdomain_expansion


def host_of(value: str) -> str:
    """Best-effort hostname extraction from a URL, host:port or bare host."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urlparse(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    if raw.startswith("["):  # [IPv6]:port
        end = raw.find("]")
        return raw[1:end].lower() if end > 0 else raw.lower()
    return raw.split("/")[0].split(":")[0].lower().rstrip(".")


def _private(addr) -> bool:
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


class ScopeFilter:
    def __init__(
        self,
        targets: list[Target] | None = None,
        *,
        program_scope: dict | None = None,
        excluded_assets: list[str] | None = None,
        allow_private: bool = False,
        extra_hosts: list[str] | None = None,
    ):
        self.targets = list(targets or [])
        self.program_scope = dict(program_scope or {})
        self.excluded = {host_of(x) for x in (excluded_assets or []) if host_of(x)}
        self.allow_private = bool(allow_private)
        self.in_entries = list(self.program_scope.get("in_scope") or [])
        self.out_entries = list(self.program_scope.get("out_of_scope") or [])

        self.authorized_hosts: set[str] = set()
        self.authorized_domains: set[str] = set()
        self.authorized_ips: set[str] = set()
        self.authorized_cidrs: list = []
        for t in self.targets:
            value = (t.value or "").lower()
            if t.is_ip:
                self.authorized_ips.add(value)
            elif value:
                self.authorized_hosts.add(value)
                # URLs and supplied subdomains stay exact-host scoped. Only a
                # bare registrable apex grants its descendants.
                if allows_subdomain_expansion(t):
                    self.authorized_domains.add(value)
            if t.cidr:
                try:
                    self.authorized_cidrs.append(ipaddress.ip_network(t.cidr, strict=False))
                except ValueError:
                    pass
        for host in extra_hosts or []:
            h = host_of(host)
            if h:
                self.authorized_hosts.add(h)

    # ------------------------------------------------------------- matching
    def register_resolved_ips(self, ips: list[str], source_host: str = "") -> None:
        if self.in_entries and source_host and not any(
            self._match_asset(e.get("asset", ""), source_host) for e in self.in_entries
        ):
            return
        for ip in ips or []:
            try:
                addr = ipaddress.ip_address(str(ip).strip())
            except ValueError:
                continue
            if not self.allow_private and _private(addr):
                continue
            self.authorized_ips.add(str(addr))

    def is_in_scope(self, value: str) -> tuple[bool, str]:
        try:
            from . import offense
            if offense.unrestricted():
                return bool(value), "unrestricted offensive mode"
        except Exception:
            pass
        host = host_of(value)
        if not host:
            return False, "empty/unparseable host"
        if host in self.excluded:
            return False, f"{host} is explicitly excluded"

        # A published scope is authoritative, including its exclusions.
        if self.in_entries:
            if any(self._match_asset(e.get("asset", ""), value) for e in self.out_entries):
                return False, f"{host} matches a program out-of-scope entry"
            try:
                addr = ipaddress.ip_address(host)
                if not self.allow_private and _private(addr):
                    return False, f"{host} blocked by private/internal guard"
                if str(addr) in self.authorized_ips:
                    return True, "resolved address of an in-scope asset"
            except ValueError:
                pass
            if any(self._match_asset(e.get("asset", ""), value) for e in self.in_entries):
                return True, "matches the published in-scope asset"
            return False, f"{host} is not listed in the published scope"

        try:
            addr = ipaddress.ip_address(host)
            if not self.allow_private and _private(addr):
                return False, f"{host} blocked by private/internal guard"
            if str(addr) in self.authorized_ips:
                return True, "authorized IP"
            for net in self.authorized_cidrs:
                if addr in net:
                    return True, f"in authorized CIDR {net}"
            return False, f"IP {host} outside authorized scope"
        except ValueError:
            pass

        if host in self.authorized_hosts:
            return True, "exact authorized host"
        for dom in self.authorized_domains:
            if host == dom or host.endswith("." + dom):
                return True, f"subdomain of authorized domain {dom}"
        return False, f"third-party/out-of-scope host {host}"

    @staticmethod
    def _match_asset(asset: str, candidate: str) -> bool:
        """Match exact assets, explicit wildcards, CIDRs and URL path prefixes."""
        asset, candidate = (asset or "").strip(), (candidate or "").strip()
        if not asset or asset.upper() == "REDACTED" or not candidate:
            return False
        try:
            net = ipaddress.ip_network(asset, strict=False)
            chost = host_of(candidate)
            return ipaddress.ip_address(chost) in net
        except ValueError:
            pass
        wildcard = "*." in asset
        normalized = asset.replace("*.", "")
        parsed = urlparse(normalized if "://" in normalized else "//" + normalized)
        ahost = (parsed.hostname or "").lower().rstrip(".")
        if not ahost:
            return False
        if "://" in candidate:
            p = urlparse(candidate)
            chost, cpath = (p.hostname or "").lower().rstrip("."), p.path or "/"
        else:
            chost = host_of(candidate)
            slash = candidate.find("/")
            cpath = candidate[slash:] if slash >= 0 else ""
        host_ok = chost.endswith("." + ahost) if wildcard else chost == ahost
        if not host_ok:
            return False
        apath = parsed.path or ""
        if apath in ("", "/"):
            return True
        if not cpath:
            return False
        prefix = apath.rstrip("/")
        return cpath == prefix or cpath.startswith(prefix + "/")

    # ------------------------------------------------------------- filtering
    def filter_values(self, values: list[str]) -> tuple[list[str], list[dict]]:
        kept, dropped = [], []
        for value in values or []:
            ok, reason = self.is_in_scope(value)
            if ok:
                kept.append(value)
            else:
                dropped.append({"value": value, "reason": reason})
        return kept, dropped

    def filter_event(self, event: dict, *, url_key: str = "url") -> dict | None:
        value = event.get(url_key) or event.get("endpoint") or event.get("asset") or ""
        if not value:
            return event
        ok, _ = self.is_in_scope(value)
        return event if ok else None

    def filter_findings(
        self, findings: list[dict], *, fields: tuple[str, ...] = ("endpoint", "asset", "url")
    ) -> tuple[list[dict], list[dict]]:
        kept, dropped = [], []
        for finding in findings or []:
            value = ""
            for key in fields:
                if finding.get(key):
                    value = str(finding[key])
                    break
            if not value:
                kept.append(finding)
                continue
            ok, reason = self.is_in_scope(value)
            if ok:
                kept.append(finding)
            else:
                dropped.append({"title": finding.get("title") or finding.get("category"),
                                "value": value, "reason": reason})
        return kept, dropped

    def scoped_urls(self, urls: list[str]) -> list[str]:
        return self.filter_values(urls)[0]

    # --------------------------------------------------------------- summary
    def summary(self) -> dict:
        return {
            "mode": "program_scope" if self.in_entries else "targets",
            "program": self.program_scope.get("name") or "",
            "platform": self.program_scope.get("platform") or "",
            "authorized_hosts": sorted(self.authorized_hosts),
            "authorized_domains": sorted(self.authorized_domains),
            "authorized_ips": sorted(self.authorized_ips),
            "authorized_cidrs": [str(n) for n in self.authorized_cidrs],
            "excluded_assets": sorted(self.excluded),
            "in_scope_entries": len(self.in_entries),
            "out_of_scope_entries": len(self.out_entries),
            "allow_private": self.allow_private,
        }
