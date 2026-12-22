"""Self-test for the business-logic / stateful abuse core (recon.bizlogic).

Fully offline/deterministic — no model, network, Docker or engine. Exercises
parameter + step classification, abuse generators (tamper values,
mass-assignment, flow mutations), the response judgements, the five decision
oracles (tampering / mass-assignment / replay / race / sequence) including their
true negatives, and finding synthesis (severity, WSTG/CWE, confidence).

    python -m eval._bizlogic_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import bizlogic as bl   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ============================================================ classification
check(bl.classify_param("price") == "price", "price")
check(bl.classify_param("totalAmount") == "price", "camelCase total->price")
check(bl.classify_param("subtotal") == "price", "subtotal->price")
check(bl.classify_param("qty") == "quantity", "qty->quantity")
check(bl.classify_param("item_count") == "quantity", "item_count->quantity")
check(bl.classify_param("discount") == "coupon", "discount->coupon NOT quantity (no 'count' substring bug)")
check(bl.classify_param("is_admin") == "role", "is_admin->role")
check(bl.classify_param("isAdmin") == "role", "isAdmin->role")
check(bl.classify_param("user_type") == "role", "user_type->role")
check(bl.classify_param("email_verified") == "flag", "email_verified->flag")
check(bl.classify_param("coupon_code") == "coupon", "coupon_code->coupon")
check(bl.classify_param("status") == "status", "status->status")
check(bl.classify_param("user_id") == "owner", "user_id->owner")
check(bl.classify_param("id") == "owner", "id->owner")
check(bl.classify_param("username") is None, "username is not owner (no bare 'user' match)")
check(bl.classify_param("color") is None, "color unclassified")
check(bl.classify_param("") is None, "empty unclassified")

check(bl.is_state_changing("POST") and bl.is_state_changing("put") and bl.is_state_changing("DELETE"), "state-changing verbs")
check(not bl.is_state_changing("GET") and not bl.is_state_changing("HEAD"), "safe verbs")
check(bl.idempotency_sensitive("/cart/checkout"), "checkout sensitive")
check(bl.idempotency_sensitive("/api/coupon/redeem"), "redeem sensitive")
check(bl.idempotency_sensitive("/account/profile") is False, "profile not sensitive")


# ============================================================ generators
tv = dict(bl.tamper_values("price"))
check("-1" in tv.values() and "0" in tv.values(), "price tamper has negative+zero")
check(len(bl.tamper_values("quantity")) == 4, "quantity has 4 tamper values")
check(("admin", "admin") in bl.tamper_values("role"), "role tamper->admin")
check(bl.tamper_values("unknown") == [], "unknown category -> no tamper values")

pl = bl.mass_assignment_payloads({"name": "x"})
check(len(pl) == len(bl.MASS_ASSIGN_FIELDS), "mass-assign: all fields injected when none present")
label0, body0 = pl[0]
check(body0.get("name") == "x" and "isAdmin" in body0, "mass-assign keeps base + adds field")
pl2 = bl.mass_assignment_payloads({"isAdmin": 1, "name": "x"})
check(all(not lab.startswith("isAdmin=") for lab, _ in pl2), "mass-assign skips already-present field (case-insensitive)")

bb = bl.benign_body(["email", "price", "qty", "id", "active", "note"])
check(bb["email"] == "tester@example.com" and bb["price"] == "1" and bb["active"] == "false" and bb["note"] == "test",
      "benign body fills plausible values by name")

ep = {"method": "POST", "url": "/buy", "params": ["price", "name", "qty"]}
checks = bl.plan_param_tampering(ep)
check(len(checks) == len(bl.tamper_values("price")) + len(bl.tamper_values("quantity")), "plan covers price+qty params")
check({c["param"] for c in checks} == {"price", "qty"}, "plan only tamperable params")
check(bl.plan_param_tampering({"method": "GET", "url": "/x", "params": ["price"]}) == [], "GET endpoint -> no tamper plan")

flow = [{"s": "login"}, {"s": "cart"}, {"s": "pay"}]
check(bl.skip_step(flow, 1) == [{"s": "login"}, {"s": "pay"}], "skip middle step")
check(bl.reorder_steps(flow, 0, 2) == [{"s": "pay"}, {"s": "cart"}, {"s": "login"}], "reorder endpoints")
check(bl.replay_step(flow, 2) == [{"s": "login"}, {"s": "cart"}, {"s": "pay"}, {"s": "pay"}], "replay duplicates step")


# ============================================================ response judgements
check(bl.is_success({"status": 200, "sample": "ok"}), "200 ok is success")
check(not bl.is_success({"status": 200, "sample": "error: invalid coupon"}), "200 with error body not success")
check(not bl.is_success({"status": 403, "sample": ""}), "403 not success")
check(not bl.is_success({"status": 500, "sample": ""}), "500 not success")
check(bl.is_rejected({"status": 409, "sample": ""}), "409 rejected")
check(bl.is_rejected({"status": 200, "sample": "coupon already redeemed"}), "already-redeemed body rejected")
check(not bl.is_rejected({"status": 200, "sample": "welcome"}), "clean body not rejected")
check(bl.reflects({"sample": '{"isAdmin": true}'}, "isAdmin"), "reflects field name")
check(bl.reflects({"sample": "total: -1.00"}, "-1"), "reflects value")
check(not bl.reflects({"sample": "ok"}, "-1"), "no false reflection")


# ============================================================ oracles
ok = {"status": 200, "sample": "order 55 created"}
# --- tampering
v = bl.decide_tampering(ok, {"status": 200, "sample": "total: -1.00"}, category="price", label="negative", value="-1")
check(v["verdict"] == "confirmed", "tampering confirmed when abusive value echoed")
v = bl.decide_tampering(ok, {"status": 200, "sample": "ok"}, category="price", label="negative", value="-1")
check(v["verdict"] == "probable", "tampering probable when accepted but not echoed")
v = bl.decide_tampering(ok, {"status": 400, "sample": "invalid price"}, category="price", label="negative", value="-1")
check(v["verdict"] == "protected", "tampering protected when rejected")
v = bl.decide_tampering({"status": 403, "sample": ""}, ok, category="price", label="x", value="-1")
check(v["verdict"] == "inconclusive", "tampering inconclusive when baseline fails")
# --- mass assignment
v = bl.decide_mass_assignment(ok, {"status": 200, "sample": '{"isAdmin": true, "id": 5}'}, field="isAdmin", value=True)
check(v["verdict"] == "confirmed", "mass-assign confirmed when field+value reflected")
v = bl.decide_mass_assignment(ok, {"status": 200, "sample": "updated"}, field="isAdmin", value=True)
check(v["verdict"] == "not_observed", "mass-assign not flagged without reflection")
v = bl.decide_mass_assignment(ok, {"status": 403, "sample": ""}, field="isAdmin", value=True)
check(v["verdict"] == "protected", "mass-assign protected when rejected")
# --- replay
v = bl.decide_replay({"status": 200, "sample": "applied"}, {"status": 200, "sample": "applied"})
check(v["verdict"] == "confirmed", "replay confirmed when once-only succeeds twice")
v = bl.decide_replay({"status": 200, "sample": "applied"}, {"status": 409, "sample": "already used"})
check(v["verdict"] == "protected", "replay protected when second rejected")
# --- race
v = bl.decide_race([{"status": 200, "sample": "ok"}, {"status": 200, "sample": "ok"}, {"status": 400, "sample": "x"}])
check(v["verdict"] == "confirmed" and v["wins"] == 2, "race confirmed with >1 concurrent success")
v = bl.decide_race([{"status": 200, "sample": "ok"}, {"status": 409, "sample": "x"}, {"status": 409, "sample": "x"}])
check(v["verdict"] == "protected" and v["wins"] == 1, "race protected with single success")
v = bl.decide_race([{"status": 400}, {"status": 400}])
check(v["verdict"] == "inconclusive", "race inconclusive with no success")
# --- sequence
check(bl.decide_sequence({"status": 200, "sample": "order placed"})["verdict"] == "confirmed", "sequence confirmed when dependent succeeds after skip")
check(bl.decide_sequence({"status": 403, "sample": ""})["verdict"] == "protected", "sequence protected")
check(bl.decide_sequence({"status": 500, "sample": ""})["verdict"] == "inconclusive", "sequence inconclusive on server error")


# ============================================================ synthesis
f = bl.synthesize_finding("Parameter tampering", "https://t/api/buy", "POST",
                          {"verdict": "confirmed", "reason": "accepted"},
                          param="role", category="role", label="admin", value="admin")
check(f["category"] == "Business logic flaw" and f["subtype"] == "Parameter tampering", "finding category+subtype")
check(f["severity"] == "critical", "role tampering is critical")
check(f["confidence"] == "confirmed" and f["wstg"] == "WSTG-BUSL-01" and f["cwe"] == "CWE-472", "tamper grounding")
check(f["source"] == "bizlogic" and f["parameter"] == "role" and len(f["reproduction_steps"]) == 3, "finding shape")

f = bl.synthesize_finding("Parameter tampering", "https://t/api/buy", "POST",
                          {"verdict": "probable", "reason": "accepted"},
                          param="price", category="price", value="-1")
check(f["severity"] == "high" and f["confidence"] == "needs-validation", "price tamper high + needs-validation when probable")

f = bl.synthesize_finding("Mass assignment", "https://t/api/profile", "PUT",
                          {"verdict": "confirmed", "reason": "reflected"},
                          param=None, label="role=admin", value="admin")
check(f["severity"] == "critical" and f["cwe"] == "CWE-915", "mass-assign role critical + CWE-915")

f = bl.synthesize_finding("Race condition", "https://t/api/withdraw", "POST",
                          {"verdict": "confirmed", "reason": "2/5"}, label="race")
check(f["severity"] == "high" and f["cwe"] == "CWE-362" and f["wstg"] == "WSTG-BUSL-04", "race grounding")

print(f"business-logic self-test PASS ({CHECKS} asserts)")
