"""Nmap Scripting Engine (NSE) integration (roadmap-2 §1, slice 3).

Reads the installed script inventory from the toolbox container's
``/usr/share/nmap/scripts/script.db``, classifies each script's safety from its
nmap categories, validates a user's script/category selection before it is ever
put on a command line, and turns NSE output already captured in the scan XML into
structured findings (raw output preserved).

Safety matters here: NSE scripts range from passive discovery to actively
intrusive brute/exploit/DoS checks. A selection that pulls in any aggressive
category is flagged so the UI can require an explicit confirmation — this module
never decides on its own to run intrusive scripts.
"""

from __future__ import annotations

import re

from . import tools as tools_mod

_SCRIPT_DB = "/usr/share/nmap/scripts/script.db"

# nmap's own categories that are potentially disruptive / aggressive. Selecting
# any of these (or a script that carries one) requires explicit confirmation.
AGGRESSIVE_CATEGORIES = {"intrusive", "brute", "exploit", "dos", "malware",
                         "fuzzer", "vuln", "external"}
# Safe-ish categories that never need confirmation.
SAFE_CATEGORIES = {"safe", "default", "discovery", "version", "auth", "broadcast"}
# All categories nmap uses (for validating a category selection).
ALL_CATEGORIES = SAFE_CATEGORIES | AGGRESSIVE_CATEGORIES

# Script-name prefix -> service topic (for grouping/filtering in the UI).
_TOPIC_PREFIXES = {
    "http": "HTTP", "ssl": "SSL/TLS", "tls": "SSL/TLS",
    "smb": "SMB", "smb2": "SMB", "ftp": "FTP", "ssh": "SSH", "smtp": "SMTP",
    "dns": "DNS", "mysql": "Database", "ms-sql": "Database", "mssql": "Database",
    "oracle": "Database", "mongodb": "Database", "pgsql": "Database",
    "redis": "Database", "couchdb": "Database", "cassandra": "Database",
    "db2": "Database", "snmp": "SNMP", "rdp": "RDP",
}

_ENTRY_RE = re.compile(r'filename\s*=\s*"([^"]+)"\s*,\s*categories\s*=\s*\{([^}]*)\}')
_CAT_RE = re.compile(r'"([^"]+)"')


def parse_script_db(text: str) -> list[dict]:
    """Parse script.db into [{name, file, categories, topic, safety}]."""
    out = []
    for m in _ENTRY_RE.finditer(text or ""):
        fname = m.group(1)
        cats = _CAT_RE.findall(m.group(2))
        name = fname[:-4] if fname.endswith(".nse") else fname
        out.append({"name": name, "file": fname, "categories": cats,
                    "topic": _topic_of(name), "safety": classify_safety(cats)})
    out.sort(key=lambda s: s["name"])
    return out


def _topic_of(name: str) -> str:
    prefix = name.split("-", 1)[0].lower()
    return _TOPIC_PREFIXES.get(prefix, "Other")


def classify_safety(categories: list[str]) -> str:
    cats = set(categories or [])
    if cats & {"intrusive", "brute", "exploit", "dos", "malware", "fuzzer"}:
        return "intrusive"
    if "vuln" in cats or "external" in cats:
        return "aggressive"
    if cats & {"safe", "default", "discovery"}:
        return "safe"
    return "other"


def inventory() -> dict:
    """Read + classify the installed NSE scripts from the toolbox container.

    Returns {available, total, by_category, by_topic, categories, scripts, error}.
    ``scripts`` is the flat list; ``by_category`` / ``by_topic`` are name lists.
    """
    if not tools_mod.container_running():
        return {"available": False, "error": "toolbox not running", "total": 0,
                "by_category": {}, "by_topic": {}, "categories": [], "scripts": []}
    rc, out, err = tools_mod._sh(
        ["docker", "exec", tools_mod.CONTAINER, "cat", _SCRIPT_DB], timeout=15)
    if rc != 0:
        return {"available": False, "error": (err or "could not read script.db").strip()[:200],
                "total": 0, "by_category": {}, "by_topic": {}, "categories": [], "scripts": []}
    scripts = parse_script_db(out)
    by_cat: dict[str, list[str]] = {}
    by_topic: dict[str, list[str]] = {}
    for s in scripts:
        for c in s["categories"]:
            by_cat.setdefault(c, []).append(s["name"])
        by_topic.setdefault(s["topic"], []).append(s["name"])
    categories = [{"name": c, "count": len(by_cat[c]),
                   "aggressive": c in AGGRESSIVE_CATEGORIES}
                  for c in sorted(by_cat)]
    return {"available": True, "total": len(scripts), "error": "",
            "by_category": by_cat, "by_topic": by_topic,
            "categories": categories, "scripts": scripts}


def validate_selection(items, installed: list[dict]) -> dict:
    """Validate selected category names and/or script names.

    ``items`` is a list (or comma string) of nmap category names and specific
    script names. Returns {ok, spec (the --script value), intrusive, unknown,
    categories, scripts, errors}. Nothing is ever shell-interpreted; tokens are
    allow-listed against the installed inventory, so there is no injection path.
    """
    if isinstance(items, str):
        items = [x.strip() for x in items.split(",")]
    items = [x for x in (items or []) if x]
    names = {s["name"] for s in installed}
    safety = {s["name"]: s["safety"] for s in installed}
    out = {"ok": False, "spec": "", "intrusive": False,
           "unknown": [], "categories": [], "scripts": [], "errors": []}
    if not items:
        out["errors"].append("No scripts or categories selected.")
        return out
    chosen = []
    for it in items:
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", it):
            out["unknown"].append(it)
            continue
        if it in ALL_CATEGORIES:
            out["categories"].append(it)
            chosen.append(it)
            if it in AGGRESSIVE_CATEGORIES:
                out["intrusive"] = True
        elif it in names:
            out["scripts"].append(it)
            chosen.append(it)
            if safety.get(it) in ("intrusive", "aggressive"):
                out["intrusive"] = True
        else:
            out["unknown"].append(it)
    if out["unknown"]:
        out["errors"].append("Unknown script(s)/category: " + ", ".join(out["unknown"]))
        return out
    out["spec"] = ",".join(chosen)
    out["ok"] = bool(chosen)
    return out


def script_help(name: str) -> dict:
    """Return nmap's own description for a script (on demand)."""
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", name or ""):
        return {"ok": False, "error": "invalid script name"}
    if not tools_mod.container_running():
        return {"ok": False, "error": "toolbox not running"}
    rc, out, err = tools_mod._sh(
        ["docker", "exec", tools_mod.CONTAINER, "nmap", f"--script-help={name}"], timeout=20)
    return {"ok": rc == 0, "name": name, "help": (out or err or "").strip()[:4000]}


# --------------------------------------------------------------------------- #
# NSE output -> findings (raw output preserved on the host/port record)
# --------------------------------------------------------------------------- #
_VULN_RE = re.compile(r"\bVULNERABLE\b|State:\s*VULNERABLE", re.I)


def findings_from_hosts(hosts: list[dict], asset: str = "") -> list[dict]:
    """Turn notable NSE script output into evidence-driven findings.

    A script whose output signals a vulnerability (``VULNERABLE`` / a vuln table)
    becomes a needs-validation finding; the raw script output is the evidence.
    """
    findings = []
    for host in hosts:
        hid = host.get("ip") or host.get("ipv6") or asset

        def _emit(script, where):
            out = (script.get("output") or "").strip()
            if not out:
                return
            if _VULN_RE.search(out):
                findings.append({
                    "category": "NSE script", "title": f"{script.get('id')} flagged a vulnerability on {where}",
                    "severity": "high", "confidence": "needs-validation",
                    "asset": asset or hid, "endpoint": where,
                    "evidence": out[:600], "description": f"nmap NSE script {script.get('id')} reported a vulnerability.",
                    "cve": _first_cve(out), "source": "nse", "references": [],
                })

        for s in host.get("hostscripts", []):
            _emit(s, hid)
        for p in host.get("ports", []):
            where = f"{hid}:{p.get('port')}/{p.get('proto', 'tcp')}"
            for s in p.get("scripts", []):
                _emit(s, where)
    return findings


def _first_cve(text: str) -> str | None:
    m = re.search(r"CVE-\d{4}-\d{3,7}", text or "", re.I)
    return m.group(0).upper() if m else None
