"""Self-test for the multi-identity object-level authorization engine (IDOR/BOLA).

Fully offline/deterministic — no model, Docker, engine or network. Exercises the
pure core in recon.authz_idor: id classification, object-reference harvesting,
URL rebuilding, the response differential, the two-account + anon-control
verdict, the single-identity enumeration verdict, and finding synthesis.

    python -m eval._authzidor_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import authz_idor as z   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ============================================================ classify_id
check(z.classify_id("123") == "numeric", "numeric id")
check(z.classify_id("550e8400-e29b-41d4-a716-446655440000") == "uuid", "uuid id")
check(z.classify_id("507f1f77bcf86cd799439011") == "objectid", "mongo objectid")
check(z.classify_id("abc123xyz") == "hashid", "alnum hashid")
check(z.classify_id("dashboard") is None, "plain word is not an id")
check(z.classify_id("profile") is None, "word without digit is not a hashid")
check(z.classify_id("api") is None and z.classify_id("v1") is None, "route stopwords excluded")
check(z.classify_id("health") is None, "health stopword excluded")
check(z.classify_id("") is None, "empty is not an id")
check(z.classify_id("1234567890123") is None, "over-long digit string excluded (phone/cc noise)")


# ============================================================ extract_refs
r = z.extract_refs("https://t.test/users/123/orders")
check(len(r) == 1 and r[0]["locus"] == "path" and r[0]["value"] == "123", "path numeric ref")
check(r[0]["kind"] == "numeric" and r[0]["template"] == "/users/{id}/orders", "path template")

check(z.extract_refs("https://t.test/api/v1/health") == [], "no refs in a route-word-only path")

rq = z.extract_refs("https://t.test/account?id=42&sort=name")
check(len(rq) == 1 and rq[0]["locus"] == "query" and rq[0]["key"] == "id" and rq[0]["value"] == "42",
      "query id ref, non-id param ignored")

ro = z.extract_refs("https://t.test/o/507f1f77bcf86cd799439011")
check(len(ro) == 1 and ro[0]["kind"] == "objectid", "objectid path ref")

check(z.extract_refs("ftp://t.test/x/1") == [], "non-http url yields no refs")


# ============================================================ apply_value / mutate_value
pref = z.extract_refs("https://t.test/users/123/orders")[0]
check(z.apply_value(pref, "999") == "https://t.test/users/999/orders", "apply to path segment")
qref = z.extract_refs("https://t.test/account?id=42&sort=name")[0]
check("id=43" in z.apply_value(qref, "43") and "sort=name" in z.apply_value(qref, "43"),
      "apply to query param keeps other params")

check(z.mutate_value("100", "numeric") == ["99", "101", "102"], "numeric neighbours")
check(z.mutate_value("abc", "uuid") == [], "non-numeric ids are not enumerated")
check(z.mutate_value("0", "numeric") == ["1", "2"], "neighbours stay non-negative")


# ============================================================ refs_from_urls / prioritize
urls = [
    "https://t.test/users/1", "https://t.test/users/2", "https://t.test/users/3",
    "https://t.test/users/4",  # 4 on one template -> per_template cap trims
    "https://t.test/doc/550e8400-e29b-41d4-a716-446655440000",
    "https://evil.test/users/9",  # out of scope -> filtered
]
refs = z.refs_from_urls(urls, in_scope=lambda u: "t.test" in u and "evil" not in u, per_template=3)
templates = [r["template"] for r in refs]
check(templates[0] == "/doc/{id}", "unguessable uuid ref prioritized first")
check(templates.count("/users/{id}") == 3, "per-template cap applied")
check(all("evil" not in r["url"] for r in refs), "out-of-scope refs filtered")


# ============================================================ summarize / similar
OWNER = z.summarize(200, '{"account":123,"holder":"alice","email":"alice@corp.test","routing":"111-11-1111","balance":99999}')
SAME = z.summarize(200, '{"account":123,"holder":"alice","email":"alice@corp.test","routing":"111-11-1111","balance":99999}')
OTHER = z.summarize(200, '{"dashboard":true,"widgets":[1,2,3],"notifications":0,"theme":"dark"}')
check(z.similar(OWNER, SAME) >= 0.99, "identical bodies ~1.0")
check(z.similar(OWNER, OTHER) < z.TH_PROBABLE, "unrelated bodies below probable threshold")
check(z.similar(None, OWNER) == 0.0, "missing summary -> 0")


# ============================================================ decide_cross_access
FORBIDDEN = z.summarize(403, "Forbidden")
# Confirmed: owner private, anon blocked, second identity gets owner's object.
v = z.decide_cross_access(OWNER, FORBIDDEN, SAME)
check(v["verdict"] == "confirmed", f"two-account BOLA confirmed, got {v['verdict']}")
check(v["similarity"] >= z.TH_CONFIRM, "confirmed similarity recorded")

# No anon control -> downgraded to probable (can't prove it was protected).
check(z.decide_cross_access(OWNER, None, SAME)["verdict"] == "probable", "no control -> probable")

# Public: anon also gets the same object.
check(z.decide_cross_access(OWNER, SAME, SAME)["verdict"] == "public", "anon-readable -> public (skip)")

# Protected: second identity denied.
check(z.decide_cross_access(OWNER, FORBIDDEN, FORBIDDEN)["verdict"] == "protected", "cross denied -> protected")
# Protected: second identity gets its own, different object.
check(z.decide_cross_access(OWNER, FORBIDDEN, OTHER)["verdict"] == "protected", "cross gets own object -> protected")
# Inconclusive: no private owner baseline.
check(z.decide_cross_access(z.summarize(404, "nope"), FORBIDDEN, SAME)["verdict"] == "inconclusive",
      "no owner baseline -> inconclusive")
check(z.decide_cross_access(z.summarize(200, "x"), FORBIDDEN, SAME)["verdict"] == "inconclusive",
      "tiny owner body -> inconclusive")


# ============================================================ decide_enumeration
SELF = z.summarize(200, '{"order":1001,"user":"alice","item":"Widget","total":4200,"status":"paid"}')
NEIGH = z.summarize(200, '{"order":1002,"user":"carol","item":"Gadget","total":1999,"status":"paid"}')
ve = z.decide_enumeration(SELF, FORBIDDEN, NEIGH)
check(ve["verdict"] == "probable", f"enumerable neighbour -> probable, got {ve['verdict']}")
# Public neighbour (anon can read it too).
check(z.decide_enumeration(SELF, NEIGH, NEIGH)["verdict"] == "public", "anon-readable neighbour -> public")
# Neighbour locked down.
check(z.decide_enumeration(SELF, FORBIDDEN, z.summarize(404, "no"))["verdict"] == "protected",
      "neighbour 404 -> protected")
# Same object echoed back.
check(z.decide_enumeration(SELF, FORBIDDEN, SELF)["verdict"] == "protected", "echoed own object -> protected")
check(z.decide_enumeration(z.summarize(404, "x"), FORBIDDEN, NEIGH)["verdict"] == "inconclusive",
      "no owner baseline -> inconclusive")


# ============================================================ synthesize_finding
f = z.synthesize_finding(pref, {"verdict": "confirmed", "reason": "B got A's object", "similarity": 0.97},
                         owner_label="alice", cross_label="bob", method="GET", mode="cross")
check(f["category"] == "Broken access control", "category")
check(f["severity"] == "high" and f["confidence"] == "confirmed", "confirmed GET -> high/confirmed")
check(f["source"] == "authz_idor" and f["wstg"] == "WSTG-ATHZ-04" and f["cwe"] == "CWE-639", "grounding tags")
check("IDOR" in f["title"], "cross title mentions IDOR")
check(len(f["reproduction_steps"]) == 3 and "bob" in f["reproduction_steps"][1], "repro names the second identity")
check(f["validation_method"] == "multi-identity object-level differential", "cross validation method")

fd = z.synthesize_finding(pref, {"verdict": "confirmed", "reason": "x", "similarity": 0.9},
                          method="DELETE", mode="cross")
check(fd["severity"] == "critical", "confirmed mutating method -> critical")

fe = z.synthesize_finding(qref, {"verdict": "probable", "reason": "enumerable", "similarity": 0.6}, mode="enum")
check(fe["confidence"] == "needs-validation" and "Enumerable" in fe["title"], "enum -> needs-validation title")
check(fe["parameter"] == "id", "query-based finding records the parameter")
check("enumeration" in fe["validation_method"], "enum validation method")

print(f"authz-idor self-test PASS ({CHECKS} asserts)")
