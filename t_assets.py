"""Tests for the per-asset consolidation that powers the asset pages (PROMPT 07).

Run:  python t_assets.py   (offline)
"""
import copy

from t_findings import BASE as _BASE
from recon import assets, findings, params


def _results():
    r = copy.deepcopy(_BASE)  # target example.test; http, tls, ports, content, jsanalyze
    r["resolution"] = {"ips": ["93.184.216.34"]}
    r["subdomains"] = {"subdomains": ["api.example.test", "dev.example.test"],
                       "provenance": {"api.example.test": ["crtsh", "otx"]},
                       "source_counts": {"crtsh": 2}}
    r["assessment"] = findings.build(r)
    r["params"] = params.inventory(r)
    return r


def test_index():
    idx = assets.asset_index(_results())
    by = {a["name"]: a for a in idx}
    # target, both subdomains and the IP from ports are all present
    for name in ["example.test", "api.example.test", "dev.example.test", "203.0.113.9"]:
        assert name in by, (name, list(by))
    assert by["example.test"]["type"] == "domain"
    assert by["api.example.test"]["type"] == "subdomain"
    assert by["203.0.113.9"]["type"] == "ip"
    # the IP owns the redis finding (by endpoint host), not the target
    assert by["203.0.113.9"]["findings"] >= 1 and by["203.0.113.9"]["ports"] == 2
    assert by["example.test"]["http"] == 1
    print(f"index: {len(idx)} assets; types + per-asset counts OK")


def test_profile_host():
    p = assets.profile(_results(), "example.test")
    assert p["type"] == "domain" and p["ips"] == ["93.184.216.34"]
    assert len(p["http"]) == 1 and p["tls"] and p["tls"]["host"] == "example.test"
    # header/cors/tls findings land here; the redis one does NOT
    assert p["findings"], "expected findings on the target host"
    assert all("203.0.113.9" not in (f.get("endpoint") or "") for f in p["findings"])
    assert any(e.get("url", "").endswith("/.env") for e in p["exposures"])
    print(f"profile(host): {len(p['http'])} http, {len(p['findings'])} findings, "
          f"{len(p['exposures'])} exposure(s), sev={p['severity_counts']}")


def test_profile_ip():
    p = assets.profile(_results(), "203.0.113.9")
    assert p["type"] == "ip" and p["ips"] == ["203.0.113.9"]
    assert len(p["ports"]) == 2, p["ports"]
    # the redis exposed-service finding is attributed here, by endpoint host
    assert any("redis" in (f.get("title", "").lower()) or "6379" in (f.get("endpoint") or "")
               for f in p["findings"]), p["findings"]
    print(f"profile(ip): {len(p['ports'])} port(s), {len(p['findings'])} finding(s) OK")


def test_unknown_asset():
    p = assets.profile(_results(), "nope.example.test")
    assert not p["found"] and p["type"] == "subdomain"
    print("profile(unknown): found=False, no data OK")


if __name__ == "__main__":
    print("asset consolidation tests:")
    test_index()
    test_profile_host()
    test_profile_ip()
    test_unknown_asset()
    print("ALL PASSED")
