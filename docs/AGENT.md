# The autonomous agent

The ReAct reasoning loop in [`recon/react_brain.py`](../recon/react_brain.py). It runs inside the `advanced_authorized` profile with a configured AI provider, during the engine's targeted-testing phase. The recon/analysis phases around it are a deterministic pipeline; the brain is a **constrained component inside that scaffolding**, never a free agent.

## Guiding principle

**Validation-first, measure-everything.** The model proposes; deterministic checks dispose. A finding becomes `confirmed` only on hard evidence — a validator oracle, or the actual recorded request/response that demonstrates it. The model's assertion alone never promotes a finding past "needs manual verification". Progress is measured on a fixed lab (see [EVAL.md](EVAL.md)): `proven ÷ planted` should climb and the false-positive rate trend to zero on every change.

## The loop

Each step is **observe → reason → act → reflect**:

1. **Observe** — the model receives a compact, token-bounded view: the discovered surface (URLs, params, OpenAPI routes, tech), what it already tried, its current hypotheses, and a **redacted excerpt of the last tool result** (response body / findings) so it can reason over actual responses, not just key names.
2. **Reason** — it forms or updates concrete, testable hypotheses (e.g. "`/api/employees/{id}` looks like an IDOR").
3. **Act** — it emits a single JSON tool call. Transport is provider-agnostic strict JSON via `recon.ai.structured_chat`, so it works with DeepSeek / OpenRouter / Ollama without a native tool-calling API.
4. **Reflect** — validator evidence is folded into candidates; confirmed oracle output makes a candidate `confirmed`.

Bounds and safety rails:

- **Step + wall-clock budget** (default 24 steps / 300 s) — decisive and economical.
- **Self-repair** — a malformed or unknown tool call is rejected with a reason and re-asked, bounded.
- **Dead-end detection** — a call already tried with the same arguments is not re-run; repeated dead ends end the loop.
- **Scope enforcement** — every call is checked against the authorized scope before execution; out-of-scope or disallowed calls are refused by the harness, not the model.

## Capabilities

The brain drives the same `AutonomousExecutor` registry the rest of the engine uses (validators, discovery, probing). The key primitive for reasoning over responses is:

- **`http_get`** — a native, scope-checked HTTP request that returns the (truncated, redacted) response **body**. Unlike the Docker-based `curl_replay` (which runs inside the toolbox container and can't reach loopback targets), `http_get` runs in the host process, so it reaches local and hosted targets alike. It uses the engine's shared scoped session, so cookies set by one call (e.g. a login) **persist automatically** on later calls.

Validators such as `sqli_validate`, `xss_validate`, and `authz_boundary_check` produce the deterministic evidence that promotes a candidate to `confirmed`.

## Authentication

When the scope carries **test identities** (supplied via the engagement form, or an eval target's `test_identities`), the brain sees them in its observation and can authenticate itself: it POSTs the identity's `login_url` with the credentials via `http_get`, and the session cookie rides along on every subsequent call through the shared session. It uses a low-privilege account to probe access-control boundaries and compares against a higher-privilege one where provided. Credentials are used only during the run.

## The synthesis step

The step-by-step loop reasons in prose and may finish without emitting a structured finding. So at loop end the brain runs one **synthesis pass**: it declares every vulnerability it confirmed, and each is then **backed with the actual recorded request/response** pulled from the loop's own history. A synthesized finding is marked `confirmed` only when it is tied to a real recorded request to that endpoint and carries reproduction steps — never on the model's say-so. This keeps recall high without manufacturing false positives.

## The evidence gate

Whatever the brain produces still passes the engine's report gate (`_is_reportable_dast_candidate`): a reportable finding needs `state == confirmed`, an in-scope HTTP(S) endpoint, a validation method, request **and** response evidence, and ≥2 reproduction steps. During evidence validation, a `confirmed` candidate that fails the gate is downgraded to `needs_manual_verification` and kept out of the report. This is the same gate the interactive workspace uses.

## Model routing

DeepSeek (`deepseek-chat`) is the default brain — reliable strict-JSON. OpenRouter exposes 300+ models (including free `:free` variants) for cheaper mechanical steps or stronger planning. The provider/model/key are resolved from engine options or the app's stored settings; for eval runs they come via `RECON_EVAL_AI_PROVIDER` / `_MODEL` / `_KEY` or the app settings (see [EVAL.md](EVAL.md)).

**Local coding-agent brains (no API key).** Besides the HTTP API providers, the brain can be a local coding-agent CLI — **Claude Code** (`claude_code`, models `sonnet`/`opus`/`haiku`), **Codex** (`codex`), or **OpenCode** (`opencode`). These use a `transport: "cli"` provider that shells out to the installed CLI and reasons through its own sign-in, so no API key is configured. The CLI is invoked as a pure reasoning engine (a guard prefix tells it to take no actions of its own); the model string is passed through, and the command can be overridden with `RECONMASTER_<PROVIDER>_CMD`. Routing, the evidence gate and everything downstream are identical to the API path.
