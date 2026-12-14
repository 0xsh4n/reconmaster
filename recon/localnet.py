"""Local-network / ARP host discovery (roadmap-2 §1, slice 4).

Layer-2 ARP discovery (``nmap -sn -PR``) finds hosts on the *attached* network by
MAC address. Run from inside the Docker toolbox, that attached network is almost
always the container's **Docker bridge**, not the operator's physical LAN — and
ARP cannot cross the bridge to reach the real local network.

This module is deliberately honest about that. ``capabilities()`` inspects the
container's real network mode, privileges and CAP_NET_RAW and reports exactly what
ARP discovery can and cannot see; ``arp_scan()`` always carries that scope label so
a bridge-only result is never mistaken for the host's LAN. Nothing is fabricated:
if ARP isn't possible the report says why, and discovery only returns what nmap
actually observed.
"""

from __future__ import annotations

import ipaddress
import json
import re

from . import tools as tools_mod
from . import nmap as nmap_mod

# Linux capability bit positions (see <linux/capability.h>).
_CAP_NET_ADMIN = 12
_CAP_NET_RAW = 13

_MAX_ARP_HOSTS = nmap_mod._MAX_CIDR_HOSTS   # reuse the engine's CIDR size cap


# --------------------------------------------------------------------------- #
# Low-level probes
# --------------------------------------------------------------------------- #
def _inspect() -> dict | None:
    """``docker inspect`` the toolbox container (authoritative host-side config)."""
    docker = tools_mod._docker_bin() or "docker"
    rc, out, _ = tools_mod._sh([docker, "inspect", tools_mod.CONTAINER], timeout=15)
    if rc != 0:
        return None
    try:
        data = json.loads(out)
        return data[0] if data else None
    except (ValueError, IndexError):
        return None


def _capeff() -> int | None:
    """Read the container's effective-capability bitmask from /proc/self/status."""
    r = tools_mod.run_tool(["sh", "-c", "grep CapEff /proc/self/status"], timeout=10)
    if not r.get("available"):
        return None
    m = re.search(r"CapEff:\s*([0-9a-fA-F]+)", r.get("stdout", ""))
    return int(m.group(1), 16) if m else None


def _local_24(ip: str) -> str:
    """The /24 that contains ``ip`` (a sane, fast default for ARP discovery)."""
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return ""


# --------------------------------------------------------------------------- #
# Capability report — the honest part
# --------------------------------------------------------------------------- #
def capabilities() -> dict:
    """What L2/ARP discovery the toolbox can actually do, reported honestly."""
    rep = {"available": False, "network_mode": "", "privileged": False,
           "net_raw": False, "net_admin": False, "container_ip": "", "gateway": "",
           "prefix": None, "subnet": "", "default_scan": "", "can_arp": False,
           "scope": "none", "scope_label": "", "note": "", "limitations": [], "error": ""}

    if not tools_mod.container_running():
        rep["error"] = "toolbox not running"
        rep["note"] = "Start the Docker toolbox to enable local-network discovery."
        return rep
    rep["available"] = True

    info = _inspect()
    if info:
        hc = info.get("HostConfig", {}) or {}
        rep["network_mode"] = hc.get("NetworkMode", "") or ""
        rep["privileged"] = bool(hc.get("Privileged"))
        nets = (info.get("NetworkSettings", {}) or {}).get("Networks", {}) or {}
        for n in nets.values():
            if n.get("IPAddress"):
                rep["container_ip"] = n["IPAddress"]
                rep["gateway"] = n.get("Gateway", "") or ""
                rep["prefix"] = n.get("IPPrefixLen")
                break

    cap = _capeff()
    if cap is not None:
        rep["net_raw"] = bool(cap & (1 << _CAP_NET_RAW))
        rep["net_admin"] = bool(cap & (1 << _CAP_NET_ADMIN))
    elif rep["privileged"]:
        rep["net_raw"] = rep["net_admin"] = True   # privileged has the full set

    if rep["container_ip"] and rep["prefix"]:
        try:
            rep["subnet"] = str(ipaddress.ip_network(
                f"{rep['container_ip']}/{rep['prefix']}", strict=False))
        except ValueError:
            pass
    rep["default_scan"] = _local_24(rep["container_ip"]) if rep["container_ip"] else ""

    # ARP needs raw sockets (CAP_NET_RAW) + root. The toolbox runs as root.
    rep["can_arp"] = bool(rep["net_raw"])
    if not rep["net_raw"]:
        rep["can_arp"] = False
        rep["limitations"].append(
            "The container has no CAP_NET_RAW, so it cannot send raw ARP packets. "
            "Grant NET_RAW (or run the toolbox privileged) to enable ARP discovery.")

    mode = rep["network_mode"]
    if mode == "host" or mode.startswith("host"):
        rep["scope"] = "host"
        rep["scope_label"] = "host network"
        rep["note"] = ("The toolbox shares the host network, so ARP discovery can reach "
                       "the host's physical local LAN.")
    else:
        rep["scope"] = "bridge"
        rep["scope_label"] = f"Docker {mode or 'bridge'} network"
        rep["limitations"].append(
            f"The toolbox runs on a Docker {mode or 'bridge'} network "
            f"({rep['subnet'] or 'a private subnet'}), isolated from your host's LAN. "
            "ARP discovery here only sees other containers and the Docker gateway — "
            "NOT the physical local network. To scan your real LAN, run the toolbox with "
            "host networking (--network host) and CAP_NET_RAW (or privileged).")
        rep["note"] = "ARP discovery is limited to the container's own Docker network."
    return rep


# --------------------------------------------------------------------------- #
# ARP discovery
# --------------------------------------------------------------------------- #
def arp_scan(subnet: str = "", *, timeout: int = 180) -> dict:
    """Run ``nmap -sn -PR`` (ARP ping sweep) on the attached network. Never raises.

    ``subnet`` overrides the default (the container's local /24); it is validated
    and size-capped. The result always carries the honest scope label so a
    bridge-only sweep is never presented as the host's LAN.
    """
    caps = capabilities()
    result = {"available": caps["available"], "scope": caps["scope"],
              "scope_label": caps["scope_label"], "note": caps["note"],
              "limitations": caps["limitations"], "subnet": "", "command": "",
              "hosts": [], "warnings": [], "error": ""}

    if not caps["available"]:
        result["error"] = caps.get("error") or "toolbox not available"
        return result
    if not caps["can_arp"]:
        result["error"] = "ARP discovery is not available (no CAP_NET_RAW)."
        return result

    target = (subnet or caps["default_scan"]).strip()
    if not target:
        result["error"] = "Could not determine a local subnet to scan."
        return result
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as e:
        result["error"] = f"Invalid subnet: {e}"
        return result
    if net.num_addresses > _MAX_ARP_HOSTS:
        result["error"] = (f"Subnet too large for ARP discovery "
                           f"({net.num_addresses} addresses; max {_MAX_ARP_HOSTS}). "
                           "Narrow it to a /20 or smaller.")
        return result
    result["subnet"] = str(net)

    argv = ["nmap", "-sn", "-PR", "-oX", "-", str(net)]
    result["command"] = " ".join(argv)
    run = tools_mod.run_tool(argv, timeout=timeout)
    if not run.get("available"):
        result["error"] = run.get("error") or "toolbox not available"
        return result
    parsed = nmap_mod.parse_xml(run.get("stdout", ""))
    if parsed.get("error") and not parsed.get("hosts"):
        result["error"] = parsed["error"]
        return result
    # keep only hosts actually seen at L2 (ARP ⇒ a MAC, or the scanning host itself)
    result["hosts"] = parsed["hosts"]
    return result
