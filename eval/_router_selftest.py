"""Offline self-test for Phase-5 model routing & cost control:

    python -m eval._router_selftest

No network, no model. Exercises the pure tier router, the budget meter's
downgrade/exhaust logic, and structured_chat's provider-failover loop (with a
stubbed single-attempt so nothing leaves the machine).
"""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import ai as ai_mod          # noqa: E402
from recon import model_router as mr     # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def run() -> int:
    # --- ladder rank + aliases -----------------------------------------
    check("deepseek flash is the cheapest rung (0)", mr.rank("deepseek", "deepseek-flash") == 0)
    check("deepseek v4-pro is the top rung (1)", mr.rank("deepseek", "deepseek-v4-pro") == 1)
    check("alias deepseek-chat maps to the cheap rung", mr.rank("deepseek", "deepseek-chat") == 0)
    check("alias deepseek-reasoner maps to the strong rung",
          mr.rank("deepseek", "deepseek-reasoner") == 1)
    check("a custom/unknown model has no rank", mr.rank("deepseek", "my-tuned-model") is None)
    check("an unknown provider has no rank", mr.rank("weirdprov", "x") is None)

    # --- role -> tier routing (ceiling = v4-pro) -----------------------
    check("planner keeps the operator ceiling (v4-pro)",
          mr.route_model("deepseek", "planner", "deepseek-v4-pro") == "deepseek-v4-pro")
    check("analysis steps one rung down to flash",
          mr.route_model("deepseek", "analysis", "deepseek-v4-pro") == "deepseek-flash")
    check("classifier drops to the cheapest rung (flash)",
          mr.route_model("deepseek", "classifier", "deepseek-v4-pro") == "deepseek-flash")

    # --- routing NEVER upgrades past the ceiling (ceiling = flash) -----
    check("planner never upgraded above a flash ceiling",
          mr.route_model("deepseek", "planner", "deepseek-flash") == "deepseek-flash")
    check("classifier stays at flash when the ceiling is already flash",
          mr.route_model("deepseek", "classifier", "deepseek-flash") == "deepseek-flash")

    # --- custom / unknown left untouched -------------------------------
    check("a custom ceiling model is returned unchanged",
          mr.route_model("deepseek", "classifier", "my-tuned-model") == "my-tuned-model")
    check("an unknown provider leaves the model unchanged",
          mr.route_model("weirdprov", "classifier", "x") == "x")
    check("a provider with no ladder (ollama) is left unchanged",
          mr.route_model("ollama", "classifier", "qwen2.5:7b-instruct") == "qwen2.5:7b-instruct")

    # --- budget downgrade forces the cheapest rung even for planner ----
    check("max_rank=0 forces planner to the cheapest rung",
          mr.route_model("deepseek", "planner", "deepseek-v4-pro", max_rank=0) == "deepseek-flash")

    # --- BudgetMeter: no cap is inert ----------------------------------
    m0 = mr.BudgetMeter()
    check("no cap -> inactive", m0.active is False)
    check("no cap -> always allows calls", m0.allow_call() is True)
    check("no cap -> never downgrades", m0.downgrade() is False)
    check("no cap -> no rank cap", m0.max_rank() is None)

    # --- BudgetMeter: USD cap with downgrade then hard stop ------------
    m = mr.BudgetMeter(cap_usd=1.00, downgrade_at=0.7)
    m.sync({"estimated_cost_usd": 0.50, "total_tokens": 100})
    check("below threshold -> no downgrade", m.downgrade() is False and m.max_rank() is None)
    check("below threshold -> still allowed", m.allow_call() is True)
    m.sync({"estimated_cost_usd": 0.80, "total_tokens": 100})
    check("past 70% -> downgrade engaged", m.downgrade() is True and m.max_rank() == 0)
    check("past 70% but under cap -> still allowed", m.allow_call() is True)
    m.sync({"estimated_cost_usd": 1.01, "total_tokens": 100})
    check("at/over cap -> exhausted", m.exhausted() is True)
    check("at/over cap -> calls halted", m.allow_call() is False)

    # --- BudgetMeter: token cap, and max-of-caps fraction --------------
    mt = mr.BudgetMeter(cap_tokens=1000)
    mt.sync({"total_tokens": 1000})
    check("token cap reached -> exhausted", mt.exhausted() is True)
    mb = mr.BudgetMeter(cap_usd=1.0, cap_tokens=1000)
    mb.sync({"estimated_cost_usd": 0.1, "total_tokens": 900})
    check("fraction is the max across caps (tokens 0.9 > usd 0.1)",
          abs(mb.fraction() - 0.9) < 1e-9)
    st = mb.state()
    check("state carries cap/spend/fraction/flags",
          st["active"] and st["cap_tokens"] == 1000 and "downgrade" in st and "exhausted" in st)

    # --- retryable-error classification --------------------------------
    check("429 is retryable", ai_mod._is_retryable_error("DeepSeek rate/quota limit hit (429)."))
    check("503 is retryable", ai_mod._is_retryable_error("OpenRouter HTTP 503: unavailable"))
    check("connection failure is retryable",
          ai_mod._is_retryable_error("Could not connect to DeepSeek: refused"))
    check("401 is NOT retryable", ai_mod._is_retryable_error("DeepSeek rejected the API key (401).") is False)
    check("402 balance is NOT retryable",
          ai_mod._is_retryable_error("DeepSeek account has insufficient balance (402).") is False)
    check("404 model-not-found is NOT retryable",
          ai_mod._is_retryable_error("DeepSeek returned 404 — model 'x' not found.") is False)

    # --- failover loop (stub the single attempt; nothing leaves the box)
    orig_once = ai_mod._structured_once
    try:
        seen: list[str] = []

        def once_429_then_ok(system, user_str, *, provider, model, api_key,
                             base_url, verify_tls, timeout, max_tokens):
            seen.append(provider)
            if provider == "deepseek":
                return {"content": "", "usage": None, "error": "DeepSeek HTTP 429 rate limit"}
            return {"content": '{"ok":true}',
                    "usage": {"total_tokens": 10, "estimated_cost_usd": 0.0}, "error": None}

        ai_mod._structured_once = once_429_then_ok
        out = ai_mod.structured_chat(
            "sys", {"x": 1}, provider="deepseek", model="deepseek-v4-pro", api_key="k",
            fallbacks=[{"provider": "openrouter", "model": "deepseek/deepseek-chat", "api_key": "k2"}])
        check("transient primary error fails over to the next provider",
              out["error"] is None and out["data"] == {"ok": True})
        check("failover is reported (deepseek -> openrouter)",
              out.get("failover", {}).get("to") == "openrouter"
              and out.get("provider") == "openrouter")
        check("both providers were tried in order", seen == ["deepseek", "openrouter"])

        # A hard config error on the primary must NOT be masked by a fallback.
        seen.clear()

        def once_404(system, user_str, *, provider, model, api_key,
                     base_url, verify_tls, timeout, max_tokens):
            seen.append(provider)
            return {"content": "", "usage": None,
                    "error": "DeepSeek returned 404 — model 'x' not found."}

        ai_mod._structured_once = once_404
        out2 = ai_mod.structured_chat(
            "sys", {"x": 1}, provider="deepseek", model="deepseek-v4-pro", api_key="k",
            fallbacks=[{"provider": "openrouter", "api_key": "k2"}])
        check("hard 404 on primary is surfaced, not masked", out2["error"] and "404" in out2["error"])
        check("hard config error does NOT try the fallback", seen == ["deepseek"])

        # Retryable error with no fallback configured -> surface the error.
        seen.clear()

        def once_always_429(system, user_str, *, provider, model, api_key,
                            base_url, verify_tls, timeout, max_tokens):
            seen.append(provider)
            return {"content": "", "usage": None, "error": "HTTP 429 rate limit"}

        ai_mod._structured_once = once_always_429
        out3 = ai_mod.structured_chat("sys", {"x": 1}, provider="deepseek",
                                      model="deepseek-v4-pro", api_key="k")
        check("retryable error with no fallback surfaces the error",
              out3["error"] and "429" in out3["error"])
        check("no fallback -> only the primary is tried", seen == ["deepseek"])
    finally:
        ai_mod._structured_once = orig_once

    print(f"\nrouter self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
