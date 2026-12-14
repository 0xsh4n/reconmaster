"""Tests for local-network / ARP discovery (roadmap-2 §1, slice 4).

Run:  python t_localnet.py   (offline — the Docker probes are monkeypatched)

The honest-reporting logic is the point of this slice, so the tests pin down how
capabilities() classifies bridge vs host networking and CAP_NET_RAW, and that
arp_scan() validates/caps subnets and always carries the scope label.
"""
from recon import localnet

# A real default-Docker CapEff (CAP_NET_RAW set, CAP_NET_ADMIN clear) and one without NET_RAW.
CAP_WITH_RAW = 0xa80425fb
CAP_NO_RAW = CAP_WITH_RAW & ~(1 << 13)

ARP_XML = """<?xml version="1.0"?>
<nmaprun args="nmap -sn -PR -oX - 172.18.0.0/24">
 <host><status state="up"/>
  <address addr="172.18.0.1" addrtype="ipv4"/>
  <address addr="4E:7D:04:DC:0E:47" addrtype="mac" vendor="Acme"/>
 </host>
 <host><status state="up"/><address addr="172.18.0.2" addrtype="ipv4"/></host>
</nmaprun>"""


class _Patch:
    """Swap module-level probes, restore on exit."""
    def __init__(self, **kw): self.kw = kw; self.old = {}
    def __enter__(self):
        for k, v in self.kw.items():
            self.old[k] = getattr(localnet, k, None)
            setattr(localnet, k, v)
        return self
    def __exit__(self, *a):
        for k, v in self.old.items(): setattr(localnet, k, v)


def _running(val=True):
    localnet.tools_mod.container_running = lambda: val


def test_local_24():
    assert localnet._local_24("172.18.0.2") == "172.18.0.0/24"
    assert localnet._local_24("10.1.2.3") == "10.1.2.0/24"
    assert localnet._local_24("bad") == ""
    print("local /24 derivation OK")


def test_capabilities_bridge():
    _running(True)
    inspect = {"HostConfig": {"NetworkMode": "docker_default", "Privileged": False},
               "NetworkSettings": {"Networks": {"docker_default": {
                   "IPAddress": "172.18.0.2", "Gateway": "172.18.0.1", "IPPrefixLen": 16}}}}
    with _Patch(_inspect=lambda: inspect, _capeff=lambda: CAP_WITH_RAW):
        c = localnet.capabilities()
    assert c["available"] and c["scope"] == "bridge"
    assert c["net_raw"] and not c["net_admin"] and c["can_arp"]
    assert c["subnet"] == "172.18.0.0/16" and c["default_scan"] == "172.18.0.0/24"
    assert c["gateway"] == "172.18.0.1" and not c["privileged"]
    joined = " ".join(c["limitations"]).lower()
    assert "not your host" in joined or "not the physical" in joined
    assert "host networking" in joined   # tells the user how to reach the real LAN
    print("capabilities (bridge): scope + CAP_NET_RAW + honest limitation OK")


def test_capabilities_host():
    _running(True)
    inspect = {"HostConfig": {"NetworkMode": "host", "Privileged": False},
               "NetworkSettings": {"Networks": {"host": {
                   "IPAddress": "192.168.1.50", "Gateway": "192.168.1.1", "IPPrefixLen": 24}}}}
    with _Patch(_inspect=lambda: inspect, _capeff=lambda: CAP_WITH_RAW):
        c = localnet.capabilities()
    assert c["scope"] == "host" and c["scope_label"] == "host network"
    assert c["can_arp"] and "local lan" in c["note"].lower()
    print("capabilities (host net): reaches the physical LAN OK")


def test_capabilities_no_netraw():
    _running(True)
    inspect = {"HostConfig": {"NetworkMode": "docker_default", "Privileged": False},
               "NetworkSettings": {"Networks": {"docker_default": {
                   "IPAddress": "172.18.0.2", "Gateway": "172.18.0.1", "IPPrefixLen": 16}}}}
    with _Patch(_inspect=lambda: inspect, _capeff=lambda: CAP_NO_RAW):
        c = localnet.capabilities()
    assert not c["net_raw"] and not c["can_arp"]
    assert any("CAP_NET_RAW" in l for l in c["limitations"])
    print("capabilities (no NET_RAW): ARP correctly reported unavailable OK")


def test_capabilities_toolbox_down():
    _running(False)
    c = localnet.capabilities()
    assert not c["available"] and c["error"] == "toolbox not running"
    print("capabilities (toolbox down): honest unavailable OK")


def _caps(can_arp=True):
    return {"available": True, "can_arp": can_arp, "default_scan": "172.18.0.0/24",
            "scope": "bridge", "scope_label": "Docker docker_default network",
            "note": "bridge only", "limitations": ["bridge limitation"], "error": ""}


def test_arp_scan_validation():
    with _Patch(capabilities=lambda: _caps(True)):
        assert "Invalid subnet" in localnet.arp_scan("not-a-subnet")["error"]
        big = localnet.arp_scan("10.0.0.0/8")
        assert "too large" in big["error"].lower(), big["error"]
    # no NET_RAW -> refused, with the scope label still carried
    with _Patch(capabilities=lambda: _caps(False)):
        r = localnet.arp_scan()
        assert "NET_RAW" in r["error"] and r["scope_label"]
    print("arp_scan validation: invalid / too-large / no-NET_RAW guarded OK")


def test_arp_scan_success():
    _running(True)
    localnet.tools_mod.run_tool = lambda argv, timeout=180: {"available": True, "stdout": ARP_XML}
    with _Patch(capabilities=lambda: _caps(True)):
        r = localnet.arp_scan("172.18.0.0/24")
    assert r["error"] == "" and r["subnet"] == "172.18.0.0/24"
    assert r["command"] == "nmap -sn -PR -oX - 172.18.0.0/24"
    assert r["scope_label"] == "Docker docker_default network"   # honest scope carried
    ips = {h["ip"] for h in r["hosts"]}
    assert ips == {"172.18.0.1", "172.18.0.2"}
    g = [h for h in r["hosts"] if h["ip"] == "172.18.0.1"][0]
    assert g["mac"] == "4E:7D:04:DC:0E:47" and g["vendor"] == "Acme"
    print("arp_scan success: command + parsed hosts (MAC/vendor) + scope OK")


if __name__ == "__main__":
    print("local-net / ARP tests:")
    test_local_24()
    test_capabilities_bridge()
    test_capabilities_host()
    test_capabilities_no_netraw()
    test_capabilities_toolbox_down()
    test_arp_scan_validation()
    test_arp_scan_success()
    print("ALL PASSED")
