"""Target parsing, validation and small shared helpers."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

try:
    import tldextract

    # Use the bundled public-suffix snapshot so we never block on a network
    # fetch; refreshed lists are nice-to-have, not required for recon.
    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # pragma: no cover - tldextract optional at runtime
    _EXTRACT = None


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


@dataclass
class Target:
    """A validated scan target."""

    raw: str
    value: str  # cleaned host or IP used everywhere downstream
    kind: str  # "domain" | "ipv4" | "ipv6"
    registered_domain: str = ""  # e.g. example.com for api.example.com
    subdomain: str = ""  # e.g. api for api.example.com
    url: str = ""  # full URL (scheme+path) when the input was a URL
    cidr: str = ""  # origin CIDR when this host came from a range expansion
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def is_ip(self) -> bool:
        return self.kind in ("ipv4", "ipv6")

    @property
    def ok(self) -> bool:
        return not self.errors


_SHARED_HOSTING_ROOTS = {
    "vercel.app", "netlify.app", "pages.dev", "github.io", "web.app",
    "firebaseapp.com", "onrender.com", "fly.dev", "herokuapp.com",
    "azurewebsites.net", "cloudfront.net", "workers.dev", "glitch.me",
    "replit.app", "repl.co", "surge.sh",
}


def is_shared_hosting_target(target: Target) -> bool:
    """Return whether a host sits on a shared deployment/hosting namespace."""
    if not target or target.is_ip:
        return False
    host = target.value.lower().rstrip(".")
    return any(host == root or host.endswith("." + root) for root in _SHARED_HOSTING_ROOTS)


def allows_subdomain_expansion(target: Target) -> bool:
    """Whether this input grants discovery beyond its exact host.

    URL inputs are exact-host requests. Bare registrable apex domains may
    expand to subdomains; a supplied subdomain/tenant remains exact-host scoped.
    """
    if not target or target.is_ip or target.url or not target.value or is_shared_hosting_target(target):
        return False
    return not target.registered_domain or target.value.lower() == target.registered_domain.lower()


def clean_host(raw: str) -> str:
    """Strip scheme, path, port, credentials and trailing dot from input."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    # A bare IP address (notably IPv6, whose colons confuse urlparse) is
    # returned as-is before any URL parsing.
    try:
        ipaddress.ip_address(raw)
        return raw.lower()
    except ValueError:
        pass
    if "://" not in raw:
        # urlparse needs a scheme to populate netloc reliably. hostname also
        # unwraps bracketed IPv6 like [2001:db8::1]:443.
        parsed = urlparse("//" + raw)
    else:
        parsed = urlparse(raw)
    host = parsed.hostname or raw
    host = host.strip().strip("/").rstrip(".").lower()
    return host


def _input_url(raw: str, host: str) -> str:
    """Return a clean full URL when the input carried a scheme or a path.

    A bare host (``example.com`` / ``192.0.2.10``) yields ``""`` — only an input
    the user pointed at a specific URL keeps its scheme/path for the crawler.
    """
    raw = (raw or "").strip()
    if not host:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            return ""
        netloc = parsed.hostname or host
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        tail = parsed.path or ""
        if parsed.query:
            tail += "?" + parsed.query
        return f"{parsed.scheme}://{netloc}{tail}"
    # No scheme: only a URL if a path follows the host (example.com/app).
    if "/" in raw.strip("/"):
        return "https://" + raw.lstrip("/")
    return ""


def parse_target(raw: str) -> Target:
    """Classify an input string as an IP address or a domain name."""
    host = clean_host(raw)
    if not host:
        return Target(raw=raw, value="", kind="invalid", errors=["Empty target."])
    full_url = _input_url(raw, host)

    # IP address?
    try:
        ip = ipaddress.ip_address(host)
        kind = "ipv6" if ip.version == 6 else "ipv4"
        t = Target(raw=raw, value=host, kind=kind, url=full_url)
        if ip.is_private or ip.is_loopback or ip.is_reserved:
            # Not fatal — the user may be testing an internal lab — but passive
            # OSINT sources will have nothing on a non-routable address.
            t.warnings.append(
                "Target is a private/reserved IP; passive OSINT sources "
                "(crt.sh, ASN/GeoIP) will likely return nothing."
            )
        return t
    except ValueError:
        pass

    # Domain name?
    if not _DOMAIN_RE.match(host):
        return Target(
            raw=raw,
            value=host,
            kind="invalid",
            errors=["Not a valid domain name or IP address."],
        )

    reg, sub = _split_domain(host)
    return Target(
        raw=raw, value=host, kind="domain", registered_domain=reg, subdomain=sub,
        url=full_url,
    )


def _split_domain(host: str) -> tuple[str, str]:
    if _EXTRACT is not None:
        ext = _EXTRACT(host)
        if ext.domain and ext.suffix:
            reg = f"{ext.domain}.{ext.suffix}"
            return reg, ext.subdomain
    # Fallback: last two labels as registered domain.
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:]), ".".join(parts[:-2])
    return host, ""


# --------------------------------------------------------------------------- #
# Multi-target parsing (domain / IP / CIDR / URL) with SSRF guards
# --------------------------------------------------------------------------- #
MAX_CIDR_HOSTS = 256   # a /24 (IPv4) or /120 (IPv6); larger ranges are rejected
MAX_TARGETS = 256      # hard cap on how many targets one request may expand to


def _unrestricted() -> bool:
    """Offensive mode is the default; BOUNTREX_RESTRICTED=1 restores legacy gates."""
    try:
        from . import offense
        return offense.unrestricted()
    except Exception:
        return True


def _is_blocked_ip(ip) -> bool:
    """SSRF guard: True for any address that must not be reached by default.

    Covers loopback (127/8, ::1), private (RFC1918, fc00::/7), link-local
    (169.254/16 — incl. the 169.254.169.254 cloud-metadata endpoint — and
    fe80::/10), reserved, multicast and the unspecified address. Offensive mode
    disables the filter so loopback/private lab and internal targets are usable.
    """
    if _unrestricted():
        return False
    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _resolve_ips(host: str, timeout: float = 2.0) -> list[str]:
    """Best-effort A/AAAA resolution with a bounded timeout. [] on failure."""
    import socket

    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []
    finally:
        socket.setdefaulttimeout(old)


def _ssrf_ok(t: Target, allow_private: bool, resolve: bool) -> tuple[bool, str]:
    """Return (allowed, reason). Blocks internal targets unless allow_private."""
    if allow_private or _unrestricted():
        return True, ""
    if t.is_ip:
        if _is_blocked_ip(ipaddress.ip_address(t.value)):
            return False, f"{t.value}: internal/reserved address blocked (SSRF guard)"
        return True, ""
    # Domain: block when it resolves only to internal addresses. If it does not
    # resolve we let it through — passive OSINT is harmless and active modules
    # resolve again with their own guards/timeouts.
    if resolve:
        ips = _resolve_ips(t.value)
        if ips and all(_is_blocked_ip(ipaddress.ip_address(a)) for a in ips):
            return False, f"{t.value}: resolves only to internal addresses (SSRF guard)"
    return True, ""


def parse_targets(raw: str, allow_private: bool = False,
                  resolve: bool = True) -> dict:
    """Parse a whitespace/comma-separated list of domains, IPs, CIDRs and URLs.

    Returns ``{targets, errors, warnings, skipped}``. CIDR ranges are expanded to
    individual hosts (bounded by ``MAX_CIDR_HOSTS``); internal/reserved targets
    are dropped unless ``allow_private`` is set. ``errors`` is fatal input the
    caller should surface; ``skipped`` counts SSRF-blocked hosts.
    """
    tokens = [tok for tok in re.split(r"[\s,]+", (raw or "").strip()) if tok]
    out: list[Target] = []
    errors: list[str] = []
    warnings: list[str] = []
    skipped = 0
    seen: set[str] = set()

    def _accept(t: Target) -> None:
        nonlocal skipped
        ok, reason = _ssrf_ok(t, allow_private, resolve)
        if not ok:
            skipped += 1
            warnings.append(reason)
            return
        if t.value in seen:
            return
        seen.add(t.value)
        out.append(t)

    for tok in tokens:
        if len(out) >= MAX_TARGETS:
            warnings.append(f"Target cap reached ({MAX_TARGETS}); extra inputs ignored.")
            break
        # CIDR range?
        if "/" in tok and "://" not in tok:
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                net = None
            if net is not None:
                if net.num_addresses > MAX_CIDR_HOSTS:
                    errors.append(f"{tok}: range too large "
                                  f"({net.num_addresses} addresses, max {MAX_CIDR_HOSTS}).")
                    continue
                hosts = list(net.hosts()) or [net.network_address]
                for ip in hosts:
                    if len(out) >= MAX_TARGETS:
                        break
                    kind = "ipv6" if ip.version == 6 else "ipv4"
                    _accept(Target(raw=tok, value=str(ip), kind=kind, cidr=tok))
                continue
        t = parse_target(tok)
        if not t.ok:
            errors.append(f"{tok}: {'; '.join(t.errors)}")
            continue
        warnings.extend(t.warnings)
        _accept(t)

    if not out and not errors:
        errors.append("No valid targets.")
    return {"targets": out, "errors": errors, "warnings": dedupe(warnings),
            "skipped": skipped}


def dedupe(seq):
    """Order-preserving de-duplication."""
    seen = set()
    out = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


DEFAULT_UA = (
    "Bountrex/1.0 (+authorized security testing; "
    "https://github.com/0xsh4n/reconmaster)"
)
