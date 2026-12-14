"""Tests for the NSE (Nmap Scripting Engine) integration (roadmap-2 §1, slice 3).

Run:  python t_nse.py   (offline — no Docker, no network)
"""
from recon import nse, nmap

SAMPLE_DB = """
Entry { filename = "http-title.nse", categories = { "default", "discovery", "safe", } }
Entry { filename = "ssl-cert.nse", categories = { "default", "safe", "discovery", } }
Entry { filename = "smb-vuln-ms17-010.nse", categories = { "vuln", } }
Entry { filename = "ftp-brute.nse", categories = { "brute", "intrusive", } }
Entry { filename = "mysql-info.nse", categories = { "default", "discovery", "safe", } }
"""

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun args="nmap --script smb-os-discovery,http-title -oX - 10.0.0.5">
 <host>
  <status state="up"/>
  <address addr="10.0.0.5" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="80">
    <state state="open"/>
    <service name="http" product="Apache httpd" version="2.4.49"/>
    <script id="http-title" output="Site title: Home"/>
    <script id="http-vuln-cve2021-41773" output="VULNERABLE: path traversal&#10;  IDs: CVE-2021-41773"/>
   </port>
  </ports>
  <hostscript>
   <script id="smb-os-discovery" output="OS: Windows 7"/>
  </hostscript>
 </host>
</nmaprun>"""


def test_parse_script_db():
    scripts = nse.parse_script_db(SAMPLE_DB)
    assert len(scripts) == 5, len(scripts)
    by = {s["name"]: s for s in scripts}
    assert by["http-title"]["categories"] == ["default", "discovery", "safe"]
    assert by["http-title"]["topic"] == "HTTP" and by["http-title"]["safety"] == "safe"
    assert by["ssl-cert"]["topic"] == "SSL/TLS"
    assert by["smb-vuln-ms17-010"]["topic"] == "SMB" and by["smb-vuln-ms17-010"]["safety"] == "aggressive"
    assert by["ftp-brute"]["topic"] == "FTP" and by["ftp-brute"]["safety"] == "intrusive"
    assert by["mysql-info"]["topic"] == "Database"
    print(f"parse_script_db: 5 scripts, topics + safety classified OK")


def test_classify_safety():
    assert nse.classify_safety(["intrusive", "brute"]) == "intrusive"
    assert nse.classify_safety(["vuln"]) == "aggressive"
    assert nse.classify_safety(["external", "discovery"]) == "aggressive"
    assert nse.classify_safety(["safe", "default"]) == "safe"
    assert nse.classify_safety(["version"]) == "other"
    print("classify_safety: intrusive / aggressive / safe / other OK")


def test_validate_selection():
    inv = nse.parse_script_db(SAMPLE_DB)
    # safe categories -> ok, not intrusive
    r = nse.validate_selection(["safe", "discovery"], inv)
    assert r["ok"] and not r["intrusive"] and r["spec"] == "safe,discovery", r
    # aggressive category -> intrusive flag set
    r = nse.validate_selection(["vuln"], inv)
    assert r["ok"] and r["intrusive"], r
    # specific safe script
    r = nse.validate_selection(["http-title"], inv)
    assert r["ok"] and not r["intrusive"] and r["scripts"] == ["http-title"], r
    # specific intrusive script
    r = nse.validate_selection(["ftp-brute"], inv)
    assert r["ok"] and r["intrusive"], r
    # a vuln script is aggressive -> confirmation required
    assert nse.validate_selection(["smb-vuln-ms17-010"], inv)["intrusive"]
    # comma string form, mixed
    r = nse.validate_selection("safe,http-title", inv)
    assert r["ok"] and r["categories"] == ["safe"] and r["scripts"] == ["http-title"]
    # unknown token
    r = nse.validate_selection(["nope-script"], inv)
    assert not r["ok"] and "nope-script" in r["unknown"], r
    # injection attempt is rejected as unknown (never reaches a command line)
    r = nse.validate_selection(["http-title; rm -rf /"], inv)
    assert not r["ok"] and r["unknown"], r
    # empty selection
    assert not nse.validate_selection([], inv)["ok"]
    print("validate_selection: categories/scripts/intrusive/unknown/injection/empty OK")


def test_findings_from_hosts():
    hosts = nmap.parse_xml(SAMPLE_XML)["hosts"]
    # the XML parser must capture both host-level and port-level scripts
    assert hosts[0]["hostscripts"] and hosts[0]["hostscripts"][0]["id"] == "smb-os-discovery"
    assert len(hosts[0]["ports"][0]["scripts"]) == 2
    fs = nse.findings_from_hosts(hosts, asset="10.0.0.5")
    # only the VULNERABLE script becomes a finding; http-title (benign) does not
    assert len(fs) == 1, [f["title"] for f in fs]
    f = fs[0]
    assert "http-vuln-cve2021-41773" in f["title"] and f["cve"] == "CVE-2021-41773"
    assert f["confidence"] == "needs-validation" and f["source"] == "nse"
    assert "VULNERABLE" in f["evidence"]
    print("findings_from_hosts: host+port scripts parsed, 1 VULNERABLE finding w/ CVE OK")


def test_build_command_scripts():
    # scripts added as --script with the validated spec
    argv, warns = nmap.build_command("10.0.0.5", "standard", scripts="default,safe")
    assert "--script" in argv and argv[argv.index("--script") + 1] == "default,safe"
    # host-discovery-only (-sn) can't carry scripts -> dropped with a warning
    argv, warns = nmap.build_command("10.0.0.5", "quick", scripts="vuln")
    assert "--script" not in argv and any("NSE" in w for w in warns), (argv, warns)
    # a malformed spec never reaches the command line
    try:
        nmap.build_command("10.0.0.5", "standard", scripts="bad;spec")
        assert False, "expected ValueError"
    except ValueError:
        pass
    print("build_command: --script added, -sn guard, malformed spec rejected OK")


if __name__ == "__main__":
    print("NSE integration tests:")
    test_parse_script_db()
    test_classify_safety()
    test_validate_selection()
    test_findings_from_hosts()
    test_build_command_scripts()
    print("ALL PASSED")
