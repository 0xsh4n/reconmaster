"""Tests for the Nmap engine (roadmap-2 §1, slice 1).

Run:  python t_nmap.py   (offline — no nmap/docker needed; the runner is not exercised here)
"""
from recon import nmap

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sS -sV -O -oX - 192.0.2.10">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Dell Inc."/>
    <hostnames><hostname name="host.example.test" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="7.4" extrainfo="protocol 2.0">
          <cpe>cpe:/a:openbsd:openssh:7.4</cpe>
        </service>
        <script id="ssh-hostkey" output="2048 aa:bb ..."/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed" reason="reset"/>
        <service name="telnet"/>
      </port>
    </ports>
    <os><osmatch name="Linux 4.15 - 5.6" accuracy="95"/></os>
  </host>
  <runstats><finished time="1" elapsed="12.3" summary="done"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"""


def test_profiles():
    assert set(nmap.PROFILES) >= {"quick", "standard", "full_tcp", "udp",
                                  "service", "os", "comprehensive", "custom"}
    pl = nmap.profile_list()
    assert len(pl) == len(nmap.PROFILES)
    assert any(p["custom"] for p in pl) and any(p["intrusive"] for p in pl)
    print(f"profiles: {len(pl)} profiles OK")


def test_build_command():
    argv, w = nmap.build_command("192.0.2.10", "standard")
    assert argv[0] == "nmap" and argv[-1] == "192.0.2.10"
    assert "-sS" in argv and "-sV" in argv and "--top-ports" in argv
    assert argv[-3:-1] == ["-oX", "-"]

    # quick = host discovery only
    argv, _ = nmap.build_command("192.0.2.10", "quick")
    assert "-sn" in argv and "-sV" not in argv

    # explicit ports override --top-ports
    argv, _ = nmap.build_command("192.0.2.10", "standard", ports="80,443,8000-8100")
    assert "--top-ports" not in argv and "-p" in argv
    assert argv[argv.index("-p") + 1] == "80,443,8000-8100"

    # unprivileged degrades SYN->connect and drops OS/UDP
    argv, w = nmap.build_command("192.0.2.10", "comprehensive", privileged=False)
    assert "-sT" in argv and "-sS" not in argv and "-O" not in argv
    assert any("connect" in x for x in w) and any("-O" in x for x in w)

    # ipv6 adds -6, skip_ping adds -Pn
    argv, _ = nmap.build_command("2001:db8::1", "standard", kind="ipv6", skip_ping=True)
    assert "-6" in argv and "-Pn" in argv

    # custom args: safe flags pass, file-output refused, bare word refused
    argv, _ = nmap.build_command("192.0.2.10", "custom", custom_args="-sV -T2")
    assert "-sV" in argv and "-T2" in argv
    for bad in ["-oN /tmp/x", "-iL hosts.txt", "example.com"]:
        try:
            nmap.build_command("192.0.2.10", "custom", custom_args=bad)
            assert False, f"should reject: {bad}"
        except ValueError:
            pass
    try:
        nmap.build_command("192.0.2.10", "nope")
        assert False
    except ValueError:
        pass
    print("command builder: profiles/ports/privilege/ipv6/custom/guard OK")


def test_validate_target():
    assert nmap.validate_target("8.8.8.8")["kind"] == "ipv4"
    assert not nmap.validate_target("10.0.0.5")["ok"]            # private refused
    assert nmap.validate_target("10.0.0.5", allow_private=True)["ok"]
    c = nmap.validate_target("8.8.8.0/30")
    assert c["ok"] and c["kind"] == "cidr" and c["hosts"] == 4
    assert not nmap.validate_target("192.168.0.0/24")["ok"]      # private CIDR refused
    assert not nmap.validate_target("8.0.0.0/4")["ok"]           # too large
    assert nmap.validate_target("scanme.example.test")["kind"] == "hostname"
    assert not nmap.validate_target("not a host!!")["ok"]
    # port spec validation
    assert nmap._validate_ports("80,443,8000-8100") == "80,443,8000-8100"
    for bad in ["80;rm", "70000", "0"]:
        try:
            nmap._validate_ports(bad); assert False, bad
        except ValueError:
            pass
    print("validation: ip/cidr/hostname/private-guard/size/ports OK")


def test_parse_xml():
    r = nmap.parse_xml(SAMPLE_XML)
    assert not r["error"] and len(r["hosts"]) == 1
    h = r["hosts"][0]
    assert h["ip"] == "192.0.2.10" and h["mac"] == "00:11:22:33:44:55"
    assert h["vendor"] == "Dell Inc." and h["state"] == "up"
    assert h["hostnames"][0]["name"] == "host.example.test"
    assert h["os"][0]["name"].startswith("Linux") and h["os"][0]["accuracy"] == 95
    # closed port 23 filtered out; 22 + 80 kept
    ports = {p["port"] for p in h["ports"]}
    assert ports == {22, 80}, ports
    ssh = next(p for p in h["ports"] if p["port"] == 22)
    assert ssh["product"] == "OpenSSH" and ssh["version"] == "7.4"
    assert ssh["cpe"] == ["cpe:/a:openbsd:openssh:7.4"]
    assert ssh["scripts"][0]["id"] == "ssh-hostkey"
    assert r["stats"]["up"] == 1
    # malformed + empty are handled, not raised
    assert nmap.parse_xml("not xml")["error"]
    assert nmap.parse_xml("")["error"]
    print(f"xml parser: 1 host, {len(h['ports'])} open ports, os/mac/scripts OK")


def test_correlate():
    hosts = [{"ip": "192.0.2.10", "ports": [
        {"port": 80, "proto": "tcp", "state": "open", "service": "http",
         "product": "Apache httpd", "version": "2.4.49"},
        {"port": 22, "proto": "tcp", "state": "open", "service": "ssh",
         "product": "OpenSSH", "version": "7.4"},
        {"port": 6379, "proto": "tcp", "state": "open", "service": "redis",
         "product": "", "version": ""},
        {"port": 443, "proto": "tcp", "state": "open", "service": "https",
         "product": "nginx", "version": "1.99.0"},
    ]}]
    fs = nmap.correlate(hosts, asset="192.0.2.10")
    cves = {f["cve"] for f in fs if f["cve"]}
    assert "CVE-2021-41773 / CVE-2021-42013" in cves
    assert "CVE-2018-15473" in cves
    # redis exposed-service finding
    assert any(f["category"] == "Exposed service" and "6379" in f["endpoint"] for f in fs)
    # current nginx must NOT produce a CVE
    assert not any("nginx" in (f.get("title", "").lower()) and f["cve"] for f in fs)
    # every finding carries evidence + endpoint (no fabricated confirms)
    assert all(f["evidence"] and f["endpoint"] and f["confidence"] == "needs-validation" for f in fs)
    print(f"correlation: {len(fs)} findings (2 CVE, 1 exposed), evidence-gated OK")


if __name__ == "__main__":
    print("nmap engine tests:")
    test_profiles()
    test_build_command()
    test_validate_target()
    test_parse_xml()
    test_correlate()
    print("ALL PASSED")
