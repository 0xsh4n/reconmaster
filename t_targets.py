"""Tests for multi-target parsing + SSRF guards + the Katana wrapper (PROMPTs 09/06).

Run:  python t_targets.py   (offline — no DNS except the local 'localhost' lookup)
"""
from recon import utils
from recon.utils import parse_target, parse_targets


def test_single_kinds():
    assert parse_target("example.com").kind == "domain"
    assert parse_target("192.0.2.10").kind == "ipv4"
    assert parse_target("2001:db8::1").kind == "ipv6"
    # URL input keeps its scheme/path for the crawler, host drives the scan
    u = parse_target("https://app.example.com/login?a=1")
    assert u.kind == "domain" and u.value == "app.example.com"
    assert u.url == "https://app.example.com/login?a=1", u.url
    # bare host/path -> https URL preserved
    assert parse_target("example.com/admin").url == "https://example.com/admin"
    # bare host -> no url
    assert parse_target("example.com").url == ""
    print("single kinds: domain / ipv4 / ipv6 / URL(host+path) OK")


def test_cidr_expansion():
    # 8.8.8.0/30 is globally routable; TEST-NET ranges (203.0.113/24 etc.) are
    # non-global and would be dropped by the SSRF guard — that is intentional.
    r = parse_targets("8.8.8.0/30", resolve=False)
    vals = [t.value for t in r["targets"]]
    # /30 -> 2 usable hosts, all carry their origin CIDR
    assert vals == ["8.8.8.1", "8.8.8.2"], vals
    assert all(t.cidr == "8.8.8.0/30" for t in r["targets"])
    # oversized range is rejected with a clear error, not expanded
    big = parse_targets("10.0.0.0/8", allow_private=True, resolve=False)
    assert not big["targets"] and any("too large" in e for e in big["errors"]), big
    print(f"CIDR: /30 -> {vals}; oversized /8 rejected OK")


def test_ssrf_guard():
    # internal targets blocked by default
    for bad in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "fe80::1"]:
        r = parse_targets(bad, resolve=False)
        assert not r["targets"] and r["skipped"] == 1, (bad, r)
    # localhost yields no scannable target (rejected as a dotless name)
    assert not parse_targets("localhost")["targets"]
    # a dotted name that resolves only to an internal address is SSRF-skipped
    orig = utils._resolve_ips
    utils._resolve_ips = lambda host, timeout=2.0: ["127.0.0.1"]
    try:
        r = parse_targets("internal.corp.example")
        assert not r["targets"] and r["skipped"] == 1, r
        # same name is allowed once the opt-in is set
        r = parse_targets("internal.corp.example", allow_private=True)
        assert [t.value for t in r["targets"]] == ["internal.corp.example"], r
    finally:
        utils._resolve_ips = orig
    # opt-in allows internal ranges (authorized labs)
    r = parse_targets("10.1.2.3", allow_private=True, resolve=False)
    assert [t.value for t in r["targets"]] == ["10.1.2.3"], r
    # public IP passes
    r = parse_targets("8.8.8.8", resolve=False)
    assert [t.value for t in r["targets"]] == ["8.8.8.8"], r
    print("SSRF: loopback/private/link-local/metadata blocked; allow_private + public pass OK")


def test_multi_and_dedupe():
    raw = "example.com, 8.8.8.8\n8.8.8.0/30  example.com"
    r = parse_targets(raw, resolve=False)
    vals = [t.value for t in r["targets"]]
    # example.com appears once; 8.8.8.8 + 2 CIDR hosts
    assert vals.count("example.com") == 1, vals
    assert "8.8.8.8" in vals and "8.8.8.1" in vals and "8.8.8.2" in vals, vals
    print(f"multi-target: {len(vals)} targets, deduped {vals}")


def test_katana_wrapper(monkeypatch=None):
    import recon.tools as tools
    calls = []

    def fake_run(argv, stdin=None, timeout=300):
        calls.append(argv)
        return {"available": True, "rc": 0,
                "lines": ["https://x.test/", "https://x.test/app.min.js",
                          "https://x.test/api/v1/users", "https://x.test/data.json"]}

    orig = tools.run_tool
    tools.run_tool = fake_run
    try:
        out = tools.katana("https://x.test", rate_limit=3)
    finally:
        tools.run_tool = orig
    argv = calls[0]
    assert "-jsl" in argv and "-jc" in argv and "-kf" in argv, argv  # JS extraction enabled
    assert out["js_files"] == ["https://x.test/app.min.js"], out["js_files"]
    assert "https://x.test/api/v1/users" in out["js_endpoints"], out["js_endpoints"]
    assert "https://x.test/data.json" in out["js_endpoints"]
    print(f"katana: -jc/-jsl/-kf present; {len(out['js_files'])} js file, "
          f"{len(out['js_endpoints'])} api endpoint(s) extracted OK")


def test_katana_fallback():
    import recon.tools as tools
    seq = [
        {"available": True, "rc": 2, "lines": [], "error": "flag provided but not defined: -jsl"},
        {"available": True, "rc": 0, "lines": ["https://x.test/"]},
    ]
    calls = []

    def fake_run(argv, stdin=None, timeout=300):
        calls.append(argv)
        return seq[len(calls) - 1]

    orig = tools.run_tool
    tools.run_tool = fake_run
    try:
        out = tools.katana("https://x.test")
    finally:
        tools.run_tool = orig
    assert len(calls) == 2, "should retry without -jsl"
    assert "-jsl" not in calls[1], calls[1]
    assert out.get("degraded") and out["urls"] == ["https://x.test/"]
    print("katana fallback: old build without -jsl retried with basic crawl OK")


if __name__ == "__main__":
    print("multi-target + SSRF + katana tests:")
    test_single_kinds()
    test_cidr_expansion()
    test_ssrf_guard()
    test_multi_and_dedupe()
    test_katana_wrapper()
    test_katana_fallback()
    print("ALL PASSED")
