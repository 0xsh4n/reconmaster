"""Tests for the vulnerability-findings engine + history (PROMPT 10). Offline.

Run:  python t_findings.py
Covers detectors (headers/CORS/cookies/TLS/content/JS/services/nuclei/redirect),
version-aware CVE correlation, dedup, and new/recurring/changed/resolved history.
"""
import pathlib
import tempfile

_TMP = pathlib.Path(tempfile.mkdtemp())
from recon import store  # noqa: E402
store.DB_PATH = _TMP / "t.db"

from recon import findings, findings_store  # noqa: E402

BASE = {
    "target": "example.test",
    "http": [{
        "url": "https://example.test", "final_url": "https://example.test", "status": 200,
        "server": "Apache/2.4.49", "powered_by": "PHP/7.2.1",
        "security_headers": {"missing": ["Content-Security-Policy", "Strict-Transport-Security",
                                         "X-Frame-Options", "X-Content-Type-Options"]},
        "set_cookie_flags": ["sid: missing HttpOnly", "sid: missing Secure"],
        "cors": {"risk": "high", "note": "reflects arbitrary Origin WITH credentials"},
    }],
    "tls": {"host": "example.test", "port": 443, "tls_version": "TLSv1.0",
            "cipher": "ECDHE-RSA-AES256-SHA", "expired": True, "not_after": "2020-01-01",
            "san": ["other.test"]},
    "content": {"checked": 40, "findings": [
        {"path": "/.env", "url": "https://example.test/.env", "category": "Environment file",
         "severity": "critical", "confidence": "confirmed", "evidence": "Environment file exposed",
         "remediation": "remove it"},
        {"path": "/swagger.json", "url": "https://example.test/swagger.json",
         "category": "API documentation", "severity": "info", "confidence": "confirmed",
         "evidence": "swagger exposed"}],
     "source_maps": [{"js": "https://example.test/app.js", "map": "https://example.test/app.js.map",
                      "severity": "medium", "confidence": "confirmed", "evidence": "source map"}]},
    "jsanalyze": {"secrets": [{"type": "AWS key", "severity": "high", "confidence": "high",
                               "url": "https://example.test/a.js"}],
                  "vulnerable_libs": [{"library": "jquery", "version": "1.7.1", "severity": "medium",
                                       "note": "XSS", "fixed_in": "3.5.0", "url": "https://example.test/a.js"}]},
    "ports": {"203.0.113.9": [{"port": 6379, "service": "redis", "banner": "-NOAUTH"},
                              {"port": 80, "service": "http", "banner": ""}]},
    "tools": {"nuclei": [{"template-id": "cve-2017-5638", "info": {"name": "Struts RCE", "severity": "critical"},
                          "matched-at": "https://example.test/x"}]},
    "url_intel": {"categories": {"redirect": [{"url": "https://example.test/go?next=http://evil"}]}},
    "oob": {"interactions": []},
}


def test_detectors():
    a = findings.build(BASE)
    cats = {f["category"] for f in a["findings"]}
    titles = " ".join(f["title"] for f in a["findings"])
    for c in ["Security headers", "CORS", "Cookie", "TLS", "Sensitive file", "API exposure",
              "Exposed secret", "Outdated software", "Exposed service", "Known vulnerability", "Open redirect"]:
        assert c in cats, f"missing category {c}: {cats}"
    # version-aware CVE: Apache 2.4.49 must fire
    assert "CVE-2021-41773" in titles, "Apache 2.4.49 CVE not correlated"
    # TLS detectors: expired + deprecated proto + hostname mismatch
    tls = [f for f in a["findings"] if f["category"] == "TLS"]
    assert any("Expired" in f["title"] for f in tls) and any("Deprecated" in f["title"] for f in tls)
    assert any("hostname mismatch" in f["title"].lower() for f in tls)
    # confidence levels present; critical present (.env + nuclei)
    assert a["counts"]["critical"] >= 2 and a["confidence_counts"]["confirmed"] >= 1
    # redis flagged high, confidence needs-validation
    svc = [f for f in a["findings"] if f["category"] == "Exposed service"][0]
    assert svc["severity"] == "high" and svc["confidence"] == "needs-validation"
    # dedupe: fingerprints unique
    fps = [f["fingerprint"] for f in a["findings"]]
    assert len(fps) == len(set(fps))
    print(f"detectors: {a['total']} findings across {len(cats)} categories; CVE correlation + dedupe OK")
    return a


def test_history():
    store.init_db(); findings_store.init_db()
    a1 = findings.build(BASE)
    h1 = findings_store.reconcile(1, 101, a1["findings"])
    assert h1["status_counts"]["new"] == a1["total"] and h1["status_counts"]["resolved"] == 0
    assert all(f["status"] == "new" for f in a1["findings"])

    # second scan: drop the redis service (resolved), change CORS evidence (changed)
    base2 = {k: v for k, v in BASE.items()}
    base2["ports"] = {"203.0.113.9": [{"port": 80, "service": "http", "banner": ""}]}
    base2["http"] = [dict(BASE["http"][0])]
    base2["http"][0]["cors"] = {"risk": "medium", "note": "reflects arbitrary Origin"}
    a2 = findings.build(base2)
    h2 = findings_store.reconcile(1, 102, a2["findings"])
    assert h2["status_counts"]["resolved"] >= 1, h2["status_counts"]
    assert any(f["status"] == "changed" for f in a2["findings"]), "CORS change not detected"
    assert any(f["status"] == "recurring" for f in a2["findings"])
    print(f"history: run1 all new; run2 {h2['status_counts']} (resolved redis, changed CORS) OK")


if __name__ == "__main__":
    print("vulnerability-findings tests:")
    test_detectors()
    test_history()
    print("ALL PASSED")
