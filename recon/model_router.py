"""Phase 5 — model routing & cost control (pure, zero heavy imports).

Two jobs, both deterministic and unit-testable in isolation:

1. **Role -> tier routing.** The ReAct brain's planning steps deserve the strong
   model; mechanical work (classification, extraction, routine triage) does not.
   Each provider has a cost-ordered *ladder* of models. Given the model the
   operator configured as their ceiling, a mechanical role is routed one or more
   rungs DOWN the ladder — never up. We never spend more than the operator chose
   for a call, and a custom/unknown model is left exactly as configured.

2. **Per-assessment budget.** :class:`BudgetMeter` reads the running
   ``token_usage`` meter (USD and/or tokens). As spend approaches the cap it
   forces every role to the cheapest rung (graceful degradation); at the cap it
   stops further model calls so the deterministic surface and whatever was
   already found still stand. No cap set -> unlimited, zero behaviour change.

The API key never passes through here; this module only ever sees model ids and
token/cost numbers.
"""

from __future__ import annotations

# Cost-ordered model ladders, CHEAPEST FIRST. Only models whose relative price we
# know go here; an operator's custom slug that is absent is left untouched.
LADDERS: dict[str, list[str]] = {
    "deepseek": ["deepseek-flash", "deepseek-v4-pro"],
    "openrouter": [
        "meta-llama/llama-3.1-8b-instruct",
        "deepseek/deepseek-chat",
        "anthropic/claude-3.5-haiku",
    ],
    "sandbase": ["deepseek/deepseek-v4-flash", "anthropic/claude-3.5-haiku"],
    "openai": ["gpt-4o-mini", "gpt-4o"],
    "token_router": ["openai/gpt-4o-mini", "anthropic/claude-3.5-haiku"],
    "ollama": [],  # local, free — nothing to route
}

# Legacy / equivalent model ids mapped onto a ladder rung of the same price class.
ALIASES: dict[str, dict[str, str]] = {
    "deepseek": {
        "deepseek-chat": "deepseek-flash",       # same price class as flash
        "deepseek-v4-flash": "deepseek-flash",
        "deepseek-reasoner": "deepseek-v4-pro",  # same price class as pro
    },
}

# Default tier per agent role. "planner" keeps the operator's ceiling; cheaper
# roles step down the ladder when a cheaper rung exists.
ROLES = ("planner", "analysis", "classifier")


def _canonical(provider: str, model: str) -> str:
    return ALIASES.get(provider, {}).get(model, model)


def rank(provider: str, model: str) -> int | None:
    """Ladder index (0 = cheapest) of ``model`` for ``provider``, or None if the
    model is not on the known ladder (custom slug / unknown provider)."""
    ladder = LADDERS.get(provider) or []
    if not ladder or not model:
        return None
    canon = _canonical(provider, str(model).strip())
    try:
        return ladder.index(canon)
    except ValueError:
        return None


def _role_target_rank(role: str, ceiling_rank: int) -> int:
    """Desired rung for a role, relative to the operator's ceiling rung.

    planner keeps the ceiling; analysis steps one rung down (if any); every other
    (mechanical) role goes to the cheapest rung.
    """
    if role == "planner":
        return ceiling_rank
    if role == "analysis":
        return max(0, ceiling_rank - 1)
    return 0


def route_model(provider: str, role: str, configured_model: str,
                *, max_rank: int | None = None) -> str:
    """Pick the model id for ``role`` on ``provider``.

    ``configured_model`` is the operator's ceiling. Returns a rung at or below it;
    never above. ``max_rank`` (from the budget meter) caps the rung further — pass
    0 to force the cheapest model. An unknown/custom ceiling is returned as-is.
    """
    ladder = LADDERS.get(provider) or []
    if not ladder:
        return configured_model
    ceiling = rank(provider, configured_model)
    if ceiling is None:
        return configured_model  # custom model: respect it, do not reroute
    target = _role_target_rank(role, ceiling)
    if max_rank is not None:
        target = min(target, max_rank)
    target = max(0, min(target, ceiling))  # clamp into [0, ceiling]
    return ladder[target]


class BudgetMeter:
    """Tracks assessment spend against an optional USD and/or token cap.

    Fed from the running ``memory.token_usage`` dict via :meth:`sync`. With no cap
    it is inert: ``allow_call`` always True, ``downgrade`` always False.
    """

    def __init__(self, cap_usd: float | None = None, cap_tokens: int | None = None,
                 downgrade_at: float = 0.7) -> None:
        self.cap_usd = float(cap_usd) if cap_usd and cap_usd > 0 else None
        self.cap_tokens = int(cap_tokens) if cap_tokens and cap_tokens > 0 else None
        # downgrade threshold as a fraction of the cap (clamped to a sane band).
        self.downgrade_at = min(0.99, max(0.1, float(downgrade_at)))
        self.spent_usd = 0.0
        self.spent_tokens = 0

    @property
    def active(self) -> bool:
        return self.cap_usd is not None or self.cap_tokens is not None

    def sync(self, token_usage: dict | None) -> None:
        if not token_usage:
            return
        self.spent_usd = float(token_usage.get("estimated_cost_usd") or 0.0)
        self.spent_tokens = int(token_usage.get("total_tokens") or 0)

    def fraction(self) -> float:
        """Highest fraction of any configured cap that has been consumed."""
        fracs = []
        if self.cap_usd:
            fracs.append(self.spent_usd / self.cap_usd)
        if self.cap_tokens:
            fracs.append(self.spent_tokens / self.cap_tokens)
        return max(fracs) if fracs else 0.0

    def exhausted(self) -> bool:
        return self.active and self.fraction() >= 1.0

    def downgrade(self) -> bool:
        return self.active and self.fraction() >= self.downgrade_at

    def allow_call(self) -> bool:
        """False once the cap is reached — the caller should stop model calls."""
        return not self.exhausted()

    def max_rank(self) -> int | None:
        """Ladder cap to pass to :func:`route_model`: 0 (cheapest) once past the
        downgrade threshold, else None (no extra cap)."""
        return 0 if self.downgrade() else None

    def state(self) -> dict:
        return {
            "active": self.active,
            "cap_usd": self.cap_usd,
            "spent_usd": round(self.spent_usd, 6),
            "cap_tokens": self.cap_tokens,
            "spent_tokens": self.spent_tokens,
            "fraction": round(self.fraction(), 4),
            "downgrade": self.downgrade(),
            "exhausted": self.exhausted(),
        }


__all__ = ["LADDERS", "ALIASES", "ROLES", "rank", "route_model", "BudgetMeter"]
