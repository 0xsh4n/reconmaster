"""Tests for the toolchain registry + health-check (PROMPT 08).

Run:  python t_tools.py   (offline — docker exec is stubbed)
"""
import pathlib
import re

from recon import toolregistry as reg
from recon import tools

SCRIPT = pathlib.Path(__file__).resolve().parent / "docker" / "install-tools.sh"


def test_registry_integrity():
    seen = set()
    for t in reg.TOOLS:
        for k in ("name", "category", "purpose", "install", "check"):
            assert t.get(k), (t.get("name"), k)
        assert t["name"] not in seen, f"duplicate {t['name']}"
        seen.add(t["name"])
        assert t["category"] in reg.CATEGORIES, t["category"]
        assert isinstance(t["check"], list) and t["check"], t["name"]
    # grouping covers every tool, in category order
    grouped = sum(len(g) for _, _, g in reg.by_category())
    assert grouped == len(reg.TOOLS)
    assert reg.get("nuclei") and reg.get("nope") is None
    print(f"registry: {len(reg.TOOLS)} tools across {len(reg.by_category())} categories OK")


def test_registry_matches_script():
    """The registry and install-tools.sh must list exactly the same tools."""
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"TOOLSPECS='([^']*)'", text, re.S)
    assert m, "TOOLSPECS block not found in install-tools.sh"
    script_names = {ln.split("|", 1)[0].strip()
                    for ln in m.group(1).splitlines() if ln.strip()}
    reg_names = set(reg.names())
    assert script_names == reg_names, (
        f"drift — only in script: {script_names - reg_names}; "
        f"only in registry: {reg_names - script_names}")
    print(f"registry <-> install-tools.sh in sync ({len(reg_names)} tools)")


def test_parse_version():
    assert tools._parse_version("Current Version: v2.6.3") == "v2.6.3"
    assert tools._parse_version("Nmap version 7.94 ( https://nmap.org )") == "7.94"
    assert tools._parse_version("no digits here") is None
    print("version parsing OK")


def _patch(monkey):
    tools._docker_bin = lambda: "docker"
    tools.container_running = lambda: True

    def fake_sh(cmd, timeout=8, **kw):
        tok = cmd[3] if len(cmd) > 3 else ""
        if tok == "censys":
            return (127, "", 'exec: "censys": executable file not found in $PATH')
        if tok == "shodan":
            return (1, "", "Traceback (most recent call last): boom")
        if tok == "subfinder":
            return (0, "", "Current Version: v2.6.3")
        if tok == "nmap":
            return (0, "Nmap version 7.94 ( https://nmap.org )", "")
        return (0, "ok", "")
    tools._sh = fake_sh


def test_health_running():
    _patch(None)
    h = tools.health(timeout_each=1)
    assert h["ready"] and h["container"]
    by = {t["name"]: t for t in h["tools"]}
    assert by["censys"]["status"] == "missing"
    assert by["shodan"]["status"] == "error"
    assert by["subfinder"]["status"] == "installed" and by["subfinder"]["version"] == "v2.6.3"
    assert by["nmap"]["version"] == "7.94"
    c = h["counts"]
    assert c["total"] == len(reg.TOOLS)
    assert c["missing"] == 1 and c["error"] == 1
    assert c["installed"] == len(reg.TOOLS) - 2 and c["unknown"] == 0
    print(f"health (running): {c['installed']}/{c['total']} installed, "
          f"{c['missing']} missing, {c['error']} error OK")


def test_health_container_down():
    tools._docker_bin = lambda: "docker"
    tools.container_running = lambda: False
    h = tools.health()
    assert not h["ready"]
    assert all(t["status"] == "unknown" and t["version"] is None for t in h["tools"])
    assert h["counts"]["unknown"] == len(reg.TOOLS)
    print("health (toolbox down): all unknown, nothing probed OK")


if __name__ == "__main__":
    print("toolchain registry + health tests:")
    test_registry_integrity()
    test_registry_matches_script()
    test_parse_version()
    test_health_running()
    test_health_container_down()
    print("ALL PASSED")
