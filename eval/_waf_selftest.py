"""Self-test for WAF false-negative discipline (recon.waf).

Fully offline/deterministic — no model, network or engine. Exercises WAF/edge
block detection (status, header and body fingerprints; vendor attribution; the
CDN-present-but-not-blocked true negative), verdict reconciliation (a negative
verdict on a blocked response becomes inconclusive-waf; a confirmed verdict is
left alone), evasion-variant generation, and the recorded-traffic coverage
summary + note.

    python -m eval._waf_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import waf   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ════════════════════════════════════════════════════════════ detection
d = waf.detect_waf(403, {"Server": "cloudflare", "CF-RAY": "abc"}, "")
check(d["blocked"] and d["vendor"] == "Cloudflare" and d["confidence"] == "high", "403 + cloudflare header -> blocked")

d = waf.detect_waf(200, {}, "<h1>Attention Required! | Cloudflare</h1> Error 1020")
check(d["blocked"] and d["vendor"] == "Cloudflare", "cloudflare block body -> blocked even on 200")

d = waf.detect_waf(403, {}, "Incapsula incident ID: 999-12345")
check(d["blocked"] and d["vendor"] == "Imperva Incapsula", "incapsula body -> blocked")

d = waf.detect_waf(429, {}, "")
check(d["blocked"] and d["confidence"] == "medium", "429 rate-limit -> blocked (medium, no vendor)")

d = waf.detect_waf(403, {}, "You don't have permission to access this resource")
check(d["blocked"], "generic 403 forbidden block phrase -> blocked")

# CDN present but a normal 200 page is NOT a block (true negative).
d = waf.detect_waf(200, {"Server": "cloudflare"}, "<html>welcome</html>")
check(not d["blocked"], "CDN header on a 200 page is not a block")
check(not waf.detect_waf(404, {}, "Not Found")["blocked"], "plain 404 is not a WAF block")
check(not waf.detect_waf(500, {}, "stack trace")["blocked"], "plain 500 is not a WAF block")

check(waf.is_block_response(403, {"server": "cloudflare"}, ""), "is_block_response convenience")


# ════════════════════════════════════════════════════════════ reconciliation
blocked = waf.detect_waf(403, {"server": "cloudflare"}, "")
clean = waf.detect_waf(200, {}, "ok")

v, note = waf.reconcile_verdict("not_vulnerable", blocked)
check(v == "inconclusive-waf" and "not shown to be safe" in note.lower(), "negative verdict + block -> inconclusive-waf")
v, note = waf.reconcile_verdict("protected", blocked)
check(v == "inconclusive-waf", "'protected' on a block is really inconclusive")
v, note = waf.reconcile_verdict("none", blocked)
check(v == "inconclusive-waf", "'none' on a block is inconclusive")

# A confirmed/positive verdict bypassed the WAF — never downgrade it.
v, note = waf.reconcile_verdict("confirmed", blocked)
check(v == "confirmed" and note == "", "confirmed verdict left alone (WAF bypass)")
v, note = waf.reconcile_verdict("vulnerable", blocked)
check(v == "vulnerable", "positive verdict left alone")
# No block -> negative verdict stands.
v, note = waf.reconcile_verdict("not_vulnerable", clean)
check(v == "not_vulnerable" and note == "", "no block -> negative verdict stands")


# ════════════════════════════════════════════════════════════ evasion
variants = waf.evasion_variants("1 AND 1=1")
labels = {x["label"] for x in variants}
check("url_encode" in labels and "double_url_encode" in labels, "url encodings generated")
check("comment_spaces" in labels and all(v["payload"] != "1 AND 1=1" for v in variants), "space-based evasions, none identical to original")
check(next(v for v in variants if v["label"] == "comment_spaces")["payload"] == "1/**/AND/**/1=1", "comment-spaces variant")
# A payload with no spaces still yields the encodings (and no space-based ones).
nos = {x["label"] for x in waf.evasion_variants("{{7*7}}")}
check("url_encode" in nos and "comment_spaces" not in nos, "no-space payload: encodings only")


# ════════════════════════════════════════════════════════════ coverage summary
entries = [
    {"url": "https://t/a?q=1", "status": 200, "server": "nginx"},
    {"url": "https://t/a?q=2", "status": 403, "server": "cloudflare"},
    {"url": "https://t/login", "status": 403, "server": "cloudflare"},
    {"url": "https://t/api", "status": 429, "server": ""},
    {"url": "https://t/ok", "status": 404, "server": ""},        # not a WAF block
]
cov = waf.waf_coverage_summary(entries)
check(cov["blocked_requests"] == 3, "3 blocked requests counted (403,403,429)")
check(cov["by_status"] == {403: 2, 429: 1}, "by_status tally")
check("Cloudflare" in cov["vendors"], "vendor attributed from Server header")
check(cov["endpoint_count"] == 3 and "https://t/a" in cov["endpoints"], "distinct endpoints (query stripped)")

note = waf.synthesize_coverage_note(cov)
check("INCONCLUSIVE" in note and "Cloudflare" in note and "3 request" in note, "coverage note states inconclusive-not-safe")
check(waf.synthesize_coverage_note(waf.waf_coverage_summary([])) == "", "no blocks -> empty note")

print(f"waf self-test PASS ({CHECKS} asserts)")
