"""Dedicated Nmap network-reconnaissance engine (roadmap-2 §1, slice 1).

This wraps the ``nmap`` binary that already lives in the Docker toolbox and turns
its XML output (``-oX -``) into structured hosts / ports / services / OS guesses,
then correlates observed service versions with the CVE rules the vuln engine
already maintains (recon/findings.py) — no duplicate CVE data.

Design points:
  * One place builds the command (``build_command``) from a named *profile* plus
    the target type, privileges and port selection — nothing shells out directly.
  * Commands are argv lists handed to ``docker exec`` (no shell), and custom
    arguments are validated against a denylist, so there is no command-injection
    surface.
  * Validation + an SSRF/scope guard (reusing recon/utils) run before any scan;
    private / out-of-scope ranges are refused unless explicitly allowed.
  * Nothing is fabricated: if nmap isn't reachable the result says so, and parsing
    only reports what the XML actually contains.

Slice 1 is the engine core (profiles, command builder, XML parser, CVE
correlation, validation). NSE, ARP/local-net discovery, the Network UI + asset
inventory and the network overview are later slices.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import xml.etree.ElementTree as ET

from . import tools as tools_mod
from . import utils
from . import nse as nse_mod
from .findings import _CVE_RULES, _RISKY_PORTS, _lt

# --------------------------------------------------------------------------- #
# Scan profiles
# --------------------------------------------------------------------------- #
# Each profile: label, description, nmap flags, whether it is potentially
# disruptive (intrusive) and whether it needs raw-socket privileges. SYN/UDP/OS
# scans need root — the toolbox container runs as root, but when privileged is
# False we degrade gracefully (SYN->connect scan, drop UDP/OS) with a warning.
PROFILES: dict[str, dict] = {
    "quick": {
        "label": "Quick Discovery",
        "desc": "Host discovery only — is the host up? No port scan.",
        "flags": ["-sn"], "intrusive": False, "needs_root": False,
    },
    "standard": {
        "label": "Standard TCP Scan",
        "desc": "SYN scan of the top 1000 TCP ports with service/version detection.",
        "flags": ["-sS", "-sV", "-T3", "--top-ports", "1000"],
        "intrusive": False, "needs_root": True,
    },
    "full_tcp": {
        "label": "Full TCP Scan",
        "desc": "SYN scan of all 65535 TCP ports — slow and noisy.",
        "flags": ["-sS", "-p-", "-T4"], "intrusive": True, "needs_root": True,
    },
    "udp": {
        "label": "UDP Scan",
        "desc": "UDP scan of the top 100 ports — slow; can disturb services.",
        "flags": ["-sU", "--top-ports", "100", "-T3"],
        "intrusive": True, "needs_root": True,
    },
    "service": {
        "label": "Service Enumeration",
        "desc": "SYN scan with service/version detection and default-safe NSE scripts.",
        "flags": ["-sS", "-sV", "-sC", "-T3", "--top-ports", "1000"],
        "intrusive": False, "needs_root": True,
    },
    "os": {
        "label": "OS Detection",
        "desc": "OS fingerprinting plus service/version detection (top 1000 TCP).",
        "flags": ["-O", "-sV", "-T3", "--top-ports", "1000"],
        "intrusive": False, "needs_root": True,
    },
    "comprehensive": {
        "label": "Comprehensive Assessment",
        "desc": "OS + versions + default scripts over the top 1000 TCP ports — disruptive.",
        "flags": ["-sS", "-sV", "-O", "-sC", "-T4", "--top-ports", "1000"],
        "intrusive": True, "needs_root": True,
    },
    "custom": {
        "label": "Custom Nmap Arguments",
        "desc": "Supply your own validated nmap flags.",
        "flags": [], "intrusive": True, "needs_root": False, "custom": True,
    },
}

# Flag prefixes refused in custom arguments: file reads/writes, script-datadir
# overrides and interactive mode. (argv is never shell-interpreted, so this is
# about scope/▸safety, not injection.) --script is allowed — NSE is a later slice
# that routes through its own validated path, but a read-only script spec here is
# harmless; the genuinely dangerous bits are file I/O and input lists.
_DENY_ARG_PREFIXES = (
    "-oN", "-oX", "-oG", "-oA", "-oS",   # write scan output to a file
    "-iL", "-iR",                         # read targets from a file / random
    "--datadir", "--script-args-file",    # load data/args from arbitrary files
    "--interactive", "--resume", "--stylesheet",
)
_MAX_CIDR_HOSTS = 4096  # refuse scanning larger ranges without an explicit split


# --------------------------------------------------------------------------- #
# Target validation + scope guard
# --------------------------------------------------------------------------- #
def validate_target(raw: str, allow_private: bool = False,
                    max_cidr_hosts: int = _MAX_CIDR_HOSTS) -> dict:
    """Classify a scan target and apply the private/scope guard.

    Returns {ok, target, kind (ipv4|ipv6|cidr|hostname), hosts (CIDR size),
    errors, warnings}. CIDR ranges are accepted whole (nmap scans them natively).
    """
    raw = (raw or "").strip()
    out = {"ok": False, "target": raw, "kind": "", "hosts": 1,
           "errors": [], "warnings": []}
    if not raw:
        out["errors"].append("Empty target.")
        return out

    # CIDR range?
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as e:
            out["errors"].append(f"Invalid CIDR: {e}")
            return out
        out["kind"] = "cidr"
        out["target"] = str(net)
        out["hosts"] = net.num_addresses
        if net.num_addresses > max_cidr_hosts:
            out["errors"].append(
                f"CIDR covers {net.num_addresses} addresses (limit {max_cidr_hosts}). "
                "Split it into smaller ranges.")
            return out
        if not allow_private and (net.is_private or net.is_loopback
                                  or net.is_link_local or net.is_reserved):
            out["errors"].append(
                "Refusing a private / internal range by default. "
                "Enable 'allow private' only for networks you are authorized to scan.")
            return out
        out["ok"] = True
        return out

    # Single IP or hostname — reuse the shared parser + SSRF guard.
    t = utils.parse_target(raw)
    if t.kind == "invalid" or not t.ok:
        out["errors"].extend(t.errors or ["Could not parse target."])
        return out
    out["target"] = t.value
    out["kind"] = {"ipv4": "ipv4", "ipv6": "ipv6"}.get(t.kind, "hostname")
    if t.is_ip:
        ip = ipaddress.ip_address(t.value)
        if not allow_private and utils._is_blocked_ip(ip):
            out["errors"].append(
                "Refusing a private / internal address by default. "
                "Enable 'allow private' only for hosts you are authorized to scan.")
            return out
    out["ok"] = True
    return out


def _validate_ports(spec: str) -> str:
    """Validate an nmap port spec like '80,443,8000-8100' or 'U:53,T:1-100'."""
    spec = (spec or "").strip()
    if not spec:
        return ""
    allowed = set("0123456789,-UT:")
    if any(c not in allowed for c in spec):
        raise ValueError("Port spec may only contain digits, commas, ranges, and U:/T: prefixes.")
    for part in spec.split(","):
        nums = part.split(":")[-1]  # drop any U:/T: proto prefix
        for n in nums.split("-"):
            if n and not (0 < int(n) <= 65535):
                raise ValueError(f"Port out of range (1-65535): {n}")
    return spec


# --------------------------------------------------------------------------- #
# Command construction
# --------------------------------------------------------------------------- #
def build_command(target: str, profile: str = "standard", *, ports: str = "",
                  privileged: bool = True, skip_ping: bool = False,
                  custom_args: str = "", scripts: str = "", kind: str = "") -> tuple[list[str], list[str]]:
    """Build the nmap argv for a target + profile. Returns (argv, warnings).

    ``scripts`` is a pre-validated ``--script`` spec (see recon/nse.validate_selection);
    it is only ever a comma list of allow-listed category/script names.

    Raises ValueError on an unknown profile, a bad port spec or an unsafe custom arg.
    """
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile '{profile}'.")
    prof = PROFILES[profile]
    warnings: list[str] = []
    argv = ["nmap"]

    if profile == "custom":
        toks = shlex.split(custom_args or "")
        if not toks:
            raise ValueError("Custom profile requires arguments.")
        for tok in toks:
            if tok.startswith("-"):
                low = tok.lower()
                if any(low == p.lower() or low.startswith(p.lower() + "=")
                       for p in _DENY_ARG_PREFIXES):
                    raise ValueError(f"Argument not allowed: {tok}")
            else:
                # a bare word in custom args would be read as an extra target
                raise ValueError(f"Unexpected non-flag argument: {tok} (the target is added automatically).")
        argv += toks
    else:
        flags = list(prof["flags"])
        if not privileged and prof.get("needs_root"):
            swapped = []
            dropped = []
            for f in flags:
                if f == "-sS":
                    swapped.append("-sT")
                elif f in ("-sU", "-O"):
                    dropped.append(f)
                else:
                    swapped.append(f)
            flags = swapped
            if "-sS" in prof["flags"]:
                warnings.append("Not privileged: using a TCP connect scan (-sT) instead of SYN (-sS).")
            if dropped:
                warnings.append(f"Not privileged: dropped {', '.join(dropped)} (needs root).")
        argv += flags

    # explicit ports override the profile's --top-ports
    if ports:
        pspec = _validate_ports(ports)
        # remove any --top-ports N the profile added
        cleaned = []
        skip = False
        for f in argv:
            if skip:
                skip = False
                continue
            if f == "--top-ports":
                skip = True
                continue
            cleaned.append(f)
        argv = cleaned + ["-p", pspec]

    # NSE scripts (already validated/allow-listed by the caller). Running scripts
    # needs a port scan; a host-discovery-only (-sn) run can't carry them.
    if scripts:
        if re.fullmatch(r"[A-Za-z0-9_.,\-]+", scripts) is None:
            raise ValueError("Invalid --script specification.")
        if "-sn" in argv:
            warnings.append("NSE scripts need a port scan; ignoring them for host-discovery (-sn).")
        else:
            argv += ["--script", scripts]

    if skip_ping and "-sn" not in argv and "-Pn" not in argv:
        argv.append("-Pn")
    if kind == "ipv6" and "-6" not in argv:
        argv.append("-6")

    argv += ["-oX", "-"]   # XML to stdout for parsing
    argv.append(target)
    return argv, warnings


# --------------------------------------------------------------------------- #
# XML output parsing
# --------------------------------------------------------------------------- #
def parse_xml(xml_text: str) -> dict:
    """Parse nmap ``-oX -`` output into structured hosts. Never raises."""
    out = {"hosts": [], "stats": {}, "command": "", "error": ""}
    if not (xml_text or "").strip():
        out["error"] = "empty nmap output"
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        out["error"] = f"could not parse nmap XML: {e}"
        return out

    out["command"] = root.get("args", "")
    for host in root.findall("host"):
        h: dict = {"ip": "", "ipv6": "", "mac": "", "vendor": "",
                   "hostnames": [], "state": "", "os": [], "ports": [], "hostscripts": []}
        status = host.find("status")
        if status is not None:
            h["state"] = status.get("state", "")
        for addr in host.findall("address"):
            kind = addr.get("addrtype")
            if kind == "ipv4":
                h["ip"] = addr.get("addr", "")
            elif kind == "ipv6":
                h["ipv6"] = addr.get("addr", "")
            elif kind == "mac":
                h["mac"] = addr.get("addr", "")
                h["vendor"] = addr.get("vendor", "")
        for hn in host.findall("./hostnames/hostname"):
            name = hn.get("name")
            if name:
                h["hostnames"].append({"name": name, "type": hn.get("type", "")})
        for om in host.findall("./os/osmatch"):
            h["os"].append({"name": om.get("name", ""),
                            "accuracy": _int(om.get("accuracy"))})
        for port in host.findall("./ports/port"):
            st = port.find("state")
            state = st.get("state", "") if st is not None else ""
            if state and state != "open" and state != "open|filtered":
                continue  # only surface open (and open|filtered) ports
            svc = port.find("service")
            p: dict = {
                "port": _int(port.get("portid")),
                "proto": port.get("protocol", "tcp"),
                "state": state,
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                "cpe": [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text],
                "scripts": [{"id": s.get("id", ""), "output": (s.get("output", "") or "").strip()}
                            for s in port.findall("script")],
            }
            h["ports"].append(p)
        h["ports"].sort(key=lambda x: (x["proto"], x["port"]))
        # host-level script results (<hostscript>), e.g. smb-os-discovery
        for s in host.findall("./hostscript/script"):
            h["hostscripts"].append({"id": s.get("id", ""),
                                     "output": (s.get("output", "") or "").strip()})
        out["hosts"].append(h)

    rs = root.find("./runstats/hosts")
    if rs is not None:
        out["stats"] = {"up": _int(rs.get("up")), "down": _int(rs.get("down")),
                        "total": _int(rs.get("total"))}
    fin = root.find("./runstats/finished")
    if fin is not None:
        out["stats"]["elapsed"] = fin.get("elapsed", "")
        out["stats"]["summary"] = fin.get("summary", "")
    return out


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- #
# Service -> CVE / risky-service correlation (reuses the vuln engine's rules)
# --------------------------------------------------------------------------- #
def correlate(hosts: list[dict], asset: str = "") -> list[dict]:
    """Turn observed services into evidence-driven finding dicts.

    * A product + version that matches a CVE rule AND is in the vulnerable range
      produces an "Outdated software" finding (needs-validation; version-gated).
    * A risky exposed service on a known port produces an "Exposed service"
      finding. Nothing fires without real evidence from the scan.
    """
    findings: list[dict] = []
    for host in hosts:
        hid = host.get("ip") or host.get("ipv6") or asset
        for p in host.get("ports", []):
            port = p.get("port")
            endpoint = f"{hid}:{port}/{p.get('proto', 'tcp')}"
            product = " ".join(x for x in (p.get("product", ""), p.get("version", "")) if x).strip()

            if p.get("product") and p.get("version"):
                for rx, min_incl, fixed_at, cve, sev, note in _CVE_RULES:
                    if re.search(rx, product, re.I) and _lt(p["version"], fixed_at) \
                            and not _lt(p["version"], min_incl):
                        findings.append({
                            "category": "Outdated software", "title": f"{p['product']} {p['version']} — {cve}",
                            "severity": sev, "confidence": "needs-validation",
                            "asset": asset or hid, "endpoint": endpoint,
                            "evidence": f"nmap -sV reported {product} on {endpoint}",
                            "description": note, "cve": cve, "source": "nmap",
                            "references": [],
                        })

            risky = _RISKY_PORTS.get(port)
            if risky and p.get("state", "").startswith("open"):
                label, sev = risky
                findings.append({
                    "category": "Exposed service", "title": f"{label} exposed on {endpoint}",
                    "severity": sev, "confidence": "needs-validation",
                    "asset": asset or hid, "endpoint": endpoint,
                    "evidence": f"nmap found {p.get('service') or label} {p.get('state')} on {endpoint}"
                                + (f" ({product})" if product else ""),
                    "description": f"{label} is reachable on {endpoint}; restrict it to trusted networks and require auth.",
                    "cve": None, "source": "nmap", "references": [],
                })
    return findings


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
def scan(target: str, profile: str = "standard", *, ports: str = "",
         allow_private: bool = False, privileged: bool = True, skip_ping: bool = False,
         custom_args: str = "", scripts: str = "", timeout: int = 600) -> dict:
    """Validate, build and run an nmap scan in the toolbox; return parsed results.

    Never raises — a validation failure or an unavailable toolbox is reported in
    the result. Honours the active cancel flag via run_tool's recorder context.
    """
    v = validate_target(target, allow_private=allow_private)
    result = {"target": v["target"], "profile": profile, "kind": v["kind"],
              "command": "", "hosts": [], "findings": [], "warnings": list(v["warnings"]),
              "raw": "", "available": False, "error": ""}
    if not v["ok"]:
        result["error"] = "; ".join(v["errors"])
        return result
    try:
        argv, warns = build_command(v["target"], profile, ports=ports,
                                    privileged=privileged, skip_ping=skip_ping,
                                    custom_args=custom_args, scripts=scripts, kind=v["kind"])
    except ValueError as e:
        result["error"] = str(e)
        return result
    result["warnings"].extend(warns)
    result["command"] = " ".join(argv)

    run = tools_mod.run_tool(argv, timeout=timeout)
    if not run.get("available"):
        result["error"] = run.get("error") or "toolbox not available"
        return result
    xml = run.get("stdout", "")
    result["raw"] = xml
    parsed = parse_xml(xml)
    if parsed.get("error") and not parsed.get("hosts"):
        result["error"] = parsed["error"]
        # keep rc-based error context if nmap itself failed
        if run.get("error"):
            result["error"] += f" (nmap: {run['error']})"
        return result
    result["available"] = True
    result["hosts"] = parsed["hosts"]
    result["stats"] = parsed.get("stats", {})
    findings = correlate(parsed["hosts"], asset=v["target"])
    if scripts:  # NSE script output -> evidence-driven findings (raw preserved)
        findings += nse_mod.findings_from_hosts(parsed["hosts"], asset=v["target"])
    result["findings"] = findings
    return result


def profile_list() -> list[dict]:
    """Profiles for the UI: id/label/desc/intrusive."""
    return [{"id": k, "label": p["label"], "desc": p["desc"],
             "intrusive": p["intrusive"], "custom": p.get("custom", False)}
            for k, p in PROFILES.items()]
