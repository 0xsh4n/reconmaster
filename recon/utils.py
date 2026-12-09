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
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def is_ip(self) -> bool:
        return self.kind in ("ipv4", "ipv6")

    @property
    def ok(self) -> bool:
        return not self.errors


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


def parse_target(raw: str) -> Target:
    """Classify an input string as an IP address or a domain name."""
    host = clean_host(raw)
    if not host:
        return Target(raw=raw, value="", kind="invalid", errors=["Empty target."])

    # IP address?
    try:
        ip = ipaddress.ip_address(host)
        kind = "ipv6" if ip.version == 6 else "ipv4"
        t = Target(raw=raw, value=host, kind=kind)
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
        raw=raw, value=host, kind="domain", registered_domain=reg, subdomain=sub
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
    "ReconMaster/1.0 (+authorized security testing; "
    "https://github.com/local/reconmaster)"
)
