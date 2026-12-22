"""Self-test for attack-surface mining (recon.surface_mining) + jsanalyzer.scan_text.

Fully offline/deterministic — no model, network or engine. Exercises subdomain
takeover CNAME classification + fingerprint detection (vulnerable vs edge vs
clean, and NXDOMAIN dangling), source-map URL discovery (comment + inline
data:), inline decode, parsing (sources + sourcesContent), interesting-source
flagging, and finding synthesis — plus the new public jsanalyzer.scan_text reused
on recovered content.

    python -m eval._surfacemining_selftest
"""

from __future__ import annotations

import base64
import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import surface_mining as sm       # noqa: E402
from recon import jsanalyzer as js           # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ════════════════════════════════════════════════════════════ takeover
check(sm.classify_cname("myapp.github.io")["service"] == "GitHub Pages", "github.io -> GitHub Pages")
check(sm.classify_cname("x.s3-website-us-east-1.amazonaws.com")["service"] == "AWS/S3", "s3 -> AWS/S3")
check(sm.classify_cname("example.com") is None, "unknown cname -> None")

# GitHub Pages dangling fingerprint -> vulnerable (directly claimable).
d = sm.detect_takeover("sub.target.com", "<h1>There isn't a GitHub Pages site here.</h1>")
check(d["verdict"] == "vulnerable" and d["service"] == "GitHub Pages", "github fingerprint -> vulnerable")
check(d["confidence"] == "needs-validation", "takeover never auto-confirmed (not claimed)")

# S3 NoSuchBucket -> vulnerable.
check(sm.detect_takeover("s.t.com", "<Error><Code>NoSuchBucket</Code></Error>")["verdict"] == "vulnerable", "s3 NoSuchBucket -> vulnerable")
# Shopify is an 'edge' provider (manual claim) -> edge verdict.
check(sm.detect_takeover("shop.t.com", "Sorry, this shop is currently unavailable")["verdict"] == "edge", "shopify -> edge")
# No fingerprint -> not vulnerable.
check(sm.detect_takeover("s.t.com", "<html>Welcome to our app</html>")["verdict"] == "not_vulnerable", "normal page -> not vulnerable")
# Dangling NXDOMAIN CNAME to a directly-claimable service -> vulnerable even without a body.
d = sm.detect_takeover("s.t.com", "", cname="foo.github.io", nxdomain=True)
check(d["verdict"] == "vulnerable" and "NXDOMAIN" in d["evidence"], "dangling NXDOMAIN -> vulnerable")
# CNAME narrows candidates: a Heroku body fingerprint under a heroku CNAME is 'edge'.
check(sm.detect_takeover("s.t.com", "No such app", cname="x.herokuapp.com")["verdict"] == "edge", "heroku edge via cname")

f = sm.synthesize_takeover_finding("sub.target.com", sm.detect_takeover("sub.target.com", "There isn't a GitHub Pages site here"))
check(f["category"] == "Subdomain takeover" and f["severity"] == "high" and f["confidence"] == "needs-validation", "takeover finding shape")
check(f["wstg"] == "WSTG-CONF-10" and f["endpoint"] == "https://sub.target.com/" and len(f["reproduction_steps"]) == 3, "takeover grounding")
fe = sm.synthesize_takeover_finding("shop.t.com", sm.detect_takeover("shop.t.com", "Sorry, this shop is currently unavailable"))
check(fe["severity"] == "medium", "edge takeover is medium")


# ════════════════════════════════════════════════════════════ source maps
check(sm.find_sourcemap_url("console.log(1)\n//# sourceMappingURL=app.min.js.map") == "app.min.js.map", "find //# sourceMappingURL")
check(sm.find_sourcemap_url("code\n//@ sourceMappingURL=/static/b.js.map\n") == "/static/b.js.map", "find //@ variant")
check(sm.find_sourcemap_url("no map here") is None, "no sourcemap -> None")
# Last reference wins.
check(sm.find_sourcemap_url("//# sourceMappingURL=a.map\n//# sourceMappingURL=b.map") == "b.map", "last sourcemap wins")

check(sm.is_inline_sourcemap("data:application/json;base64,eyJ2IjoxfQ=="), "inline data: detected")
check(not sm.is_inline_sourcemap("app.js.map"), "regular ref not inline")
inline = "data:application/json;base64," + base64.b64encode(b'{"version":3,"sources":["a.js"]}').decode()
check('"sources"' in (sm.decode_inline_sourcemap(inline) or ""), "inline base64 decoded")

check(sm.resolve_sourcemap_url("https://t/static/app.min.js", "app.min.js.map") == "https://t/static/app.min.js.map", "relative sourcemap resolved")

MAP = ('{"version":3,"sources":["webpack:///./src/config/secret.js","webpack:///./node_modules/x/i.js",'
       '"webpack:///./src/api.js"],"sourcesContent":["const API_KEY=\\"AKIAIOSFODNN7EXAMPLE\\";","lib","export const u=1;"]}')
parsed = sm.parse_sourcemap(MAP)
check(parsed["sources_count"] == 3 and parsed["has_content"], "sourcemap parsed w/ content")
check("webpack:///./src/config/secret.js" in parsed["sources_content"], "sourcesContent mapped to source path")
check(sm.parse_sourcemap("not json").get("error"), "malformed sourcemap -> error")

flagged = sm.interesting_sources(parsed["sources"])
paths = {x["path"] for x in flagged}
check("webpack:///./src/config/secret.js" in paths, "config/secret source flagged")
check("webpack:///./node_modules/x/i.js" not in paths, "node_modules source NOT flagged")

f = sm.synthesize_sourcemap_finding("https://t/app.min.js", "https://t/app.min.js.map", parsed, flagged)
check(f["category"] == "Source map exposed" and f["confidence"] == "confirmed", "sourcemap finding shape")
check(f["severity"] == "medium" and f["cwe"] == "CWE-540", "sourcemap medium (has content/flagged) + CWE-540")
# Paths-only map (no content, nothing interesting) -> low.
low = sm.synthesize_sourcemap_finding("https://t/v.js", "https://t/v.js.map",
                                      sm.parse_sourcemap('{"version":3,"sources":["webpack:///./node_modules/x.js"]}'), [])
check(low["severity"] == "low", "paths-only sourcemap is low")


# ════════════════════════════════════════════════════════════ scan_text reuse
rec = js.scan_text("const API_KEY=\"AKIAIOSFODNN7EXAMPLE\"; fetch('/api/internal/users');", "https://t/app.min.js.map")
check(any(s["type"] == "AWS access key id" for s in rec["secrets"]), "recovered content re-scanned finds AWS key")
check(any("/api/internal/users" in e for e in rec["endpoints"]), "recovered content re-scanned finds endpoint")

print(f"surface-mining self-test PASS ({CHECKS} asserts)")
