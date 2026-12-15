"""The recon toolchain registry (PROMPT 08) — one source of truth.

Every external CLI the toolbox ships is listed here with its category, purpose,
how it is installed, and the command used to prove it is present. This drives:
  * the programmatic health-check (recon/tools.health),
  * the Docker build-time verification (docker/install-tools.sh check).

t_tools.py asserts that this registry and install-tools.sh stay in step, so a tool
can never be added to one and forgotten in the other.

``check`` is an argv run inside the container; exit code 0 means installed. Where a
tool has no real --version, the check just proves the binary/script is reachable.
"""

from __future__ import annotations

# Ordered category labels (used for grouping in the UI).
CATEGORIES = {
    "subdomains": "Subdomain discovery",
    "dns": "DNS",
    "http": "HTTP probing",
    "crawl": "Crawling & URLs",
    "proxy": "Interception",
    "vuln": "Vulnerability scanning",
    "ports": "Port scanning",
    "osint": "OSINT",
    "oob": "Out-of-band",
}

TOOLS = [
    {"name": "subfinder", "category": "subdomains",
     "purpose": "Passive subdomain enumeration",
     "install": "GitHub release", "check": ["subfinder", "-version"],
     "docs": "https://github.com/projectdiscovery/subfinder"},
    {"name": "ffuf", "category": "crawl",
     "purpose": "Rate-limited web path discovery",
     "install": "GitHub release", "check": ["ffuf", "-V"],
     "docs": "https://github.com/ffuf/ffuf"},
    {"name": "arjun", "category": "crawl",
     "purpose": "HTTP parameter discovery",
     "install": "pip", "check": ["arjun", "-h"],
     "docs": "https://github.com/s0md3v/Arjun"},
    {"name": "subcracker", "category": "subdomains",
     "purpose": "Active subdomain brute-forcing",
     "install": "git + pip", "check": ["sh", "-c", "test -f /opt/subcracker/subcracker.py && echo installed"],
     "docs": "https://github.com/0xsh4n/subcracker"},
    {"name": "dnsx", "category": "dns",
     "purpose": "Fast DNS resolution & record probing",
     "install": "GitHub release", "check": ["dnsx", "-version"],
     "docs": "https://github.com/projectdiscovery/dnsx"},
    {"name": "httpx", "category": "http",
     "purpose": "HTTP probing, titles, tech & status",
     "install": "GitHub release", "check": ["httpx", "-version"],
     "docs": "https://github.com/projectdiscovery/httpx"},
    {"name": "katana", "category": "crawl",
     "purpose": "Crawling + JS endpoint extraction",
     "install": "GitHub release", "check": ["katana", "-version"],
     "docs": "https://github.com/projectdiscovery/katana"},
    {"name": "gau", "category": "crawl",
     "purpose": "Known-URL discovery from OSINT archives",
     "install": "GitHub release", "check": ["gau", "--version"],
     "docs": "https://github.com/lc/gau"},
    {"name": "mitmdump", "category": "proxy",
     "purpose": "Live HTTP interception for captured traffic and findings",
     "install": "pip", "check": ["mitmdump", "--version"],
     "docs": "https://mitmproxy.org"},
    {"name": "nuclei", "category": "vuln",
     "purpose": "Template-based vulnerability scanning",
     "install": "GitHub release", "check": ["nuclei", "-version"],
     "docs": "https://github.com/projectdiscovery/nuclei"},
    {"name": "dalfox", "category": "vuln",
     "purpose": "XSS scanning & parameter analysis",
     "install": "GitHub release", "check": ["dalfox", "--version"],
     "docs": "https://github.com/hahwul/dalfox"},
    {"name": "nmap", "category": "ports",
     "purpose": "Service/port scanning & detection",
     "install": "apt", "check": ["nmap", "--version"],
     "docs": "https://nmap.org"},
    {"name": "shodan", "category": "osint",
     "purpose": "Shodan host intelligence (needs API key)",
     "install": "pip", "check": ["shodan", "version"],
     "docs": "https://cli.shodan.io"},
    {"name": "censys", "category": "osint",
     "purpose": "Censys host/cert intelligence (needs API key)",
     "install": "pip", "check": ["censys", "--version"],
     "docs": "https://github.com/censys/censys-python"},
    {"name": "interactsh-client", "category": "oob",
     "purpose": "Out-of-band interaction capture (OOB/SSRF)",
     "install": "GitHub release", "check": ["interactsh-client", "-version"],
     "docs": "https://github.com/projectdiscovery/interactsh"},
]


def names() -> list[str]:
    return [t["name"] for t in TOOLS]


def get(name: str) -> dict | None:
    for t in TOOLS:
        if t["name"] == name:
            return t
    return None


def by_category() -> list[tuple[str, str, list[dict]]]:
    """[(key, label, [tools…])] in CATEGORIES order, only non-empty groups."""
    out = []
    for key, label in CATEGORIES.items():
        group = [t for t in TOOLS if t["category"] == key]
        if group:
            out.append((key, label, group))
    return out
