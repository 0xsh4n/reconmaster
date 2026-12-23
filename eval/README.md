# ReconMaster — Phase 0: ground-truth lab + eval harness

The scoreboard every later phase is measured against. It points the **real**
`AutonomousCoordinator` at a docker-compose lab of known-vulnerable targets,
scores what it finds against a hand-curated ground-truth bug list (mapped to
WSTG + CWE), and writes a scorecard plus a regression diff against the previous
run.

> **North-star metric:** on the fixed lab, `proven ÷ planted` climbs and the
> false-positive rate trends to ~0, re-measured on every change.

Nothing in `recon/` imports this package; it is evaluation scaffolding only.

## Quick start

```powershell
# instant, offline - proves the scoring + gate math (no Docker, no model)
python -m eval._selftest

# offensive-mode offline proof: guards, disposable inbox, OTP bypass battery, engine live signup harness
python -m eval._offense_selftest

# real-HTTP mock lab demo -> docs/offense-demo-results.json + findings report (includes main-engine live signup harness)
python -m eval._offense_demo

# validate the lab + ground truth without pulling images or running the engine
python -m eval.harness --dry-run

# the real thing: bring the lab up and print a scorecard
python -m eval.harness

# a subset, assuming the lab is already running
python -m eval.harness --no-up --targets vampi,juice-shop

# tear the lab down
python -m eval.harness --down
```

The harness runs against an **isolated** database (`eval/.state/eval.db`) and
never touches the product's `reconmaster.db`.

## The lab (`docker-compose.yml`)

| Target      | Surface | Host URL                | Image                       |
|-------------|---------|-------------------------|-----------------------------|
| juice-shop  | web     | http://localhost:8081   | `bkimminich/juice-shop`     |
| dvwa        | web     | http://localhost:8082   | `ghcr.io/digininja/dvwa`    |
| webgoat     | web     | http://localhost:8083   | `webgoat/webgoat`           |
| vampi       | api     | http://localhost:8084   | `erev0s/vampi` (`vulnerable=1`) |
| dvga        | graphql | http://localhost:8085   | `dolevf/dvga`               |

Readiness is decided by polling each target's HTTP port (not by compose
healthchecks), because the images ship different shell tooling.

## Ground truth (`targets/<name>/ground_truth.json`)

Each planted bug carries:

- `id`, `name` — stable identity (the diff tracks bugs by `id`)
- `wstg`, `cwe` — OWASP WSTG test id + CWE
- `category` — the engine finding category it should surface under
- `endpoint_match` — substrings the matching finding's endpoint/param must contain
  (empty = category-only match, e.g. missing headers)
- `auth_required` — needs an authenticated session the engine can't yet hold
- `baseline_expected` — whether **today's** deterministic engine (no model, no
  browser) should plausibly reach it; used for the `reachable_proven_ratio`
- `detectable_by` — which capability/phase closes the gap (`brain` = Phase 1,
  `browser` = Phase 4, `interactsh_oob` = Phase 3, …)

38 bugs across the 5 targets today. To add one, drop a new object in the right
file — the harness picks it up automatically.

## Scoring (`scorer.py`, pure/offline-testable)

- **found** — ≥1 engine finding matches the bug (category class + endpoint token)
- **proven** — a matching finding is *confirmed* (oracle-backed, not "needs review")
- **missed** — no match
- **false positive** — a *confirmed vuln-claim* finding matching no planted bug
  (recon/enumeration output never counts as an FP)

## Scorecards (`scorecards/`)

Each run writes `scorecard-<timestamp>.json` and updates `latest.json`, then
diffs the new card against the previous `latest.json`:

- **improvements** — a bug that moved missed→found→proven, or fewer FPs
- **regressions** — the reverse, or new FPs

A run with regressions **exits non-zero**, so it works as a pre-commit / CI gate.

## No model required (and when you want one)

With no AI key the engine runs only its deterministic surface — the harness
still prints a valid baseline scorecard (mostly `reachable` bugs; auth- and
client-side bugs show as honest misses). That is Phase 0 and costs nothing.

To let the reasoning loop run (Phase 1), set a key **and** use the advanced
profile (the ReAct brain only engages on `advanced_authorized` with a model):

```powershell
$env:RECON_EVAL_AI_KEY      = "..."                # required to enable the model
$env:RECON_EVAL_AI_PROVIDER = "deepseek"           # optional (default deepseek)
$env:RECON_EVAL_AI_MODEL    = "deepseek-reasoner"  # optional
$env:RECON_EVAL_AI_BASE_URL = "..."                # optional (OpenRouter etc.)
python -m eval.harness --no-up --profile advanced_authorized --budget 300
```

### Phase 1 — the ReAct reasoning brain

With the advanced profile + a model, the engine's `targeted_vuln_testing` phase
is driven by `recon/react_brain.py`: a bounded **observe → reason → act →
reflect** loop. The model forms hypotheses over the discovered surface and picks
one guarded capability call at a time (strict JSON, never shell); validator
evidence — not the model's say-so — is what turns a hypothesis into a *confirmed*
candidate. The loop has a step + wall-clock budget, dead-end backtracking, and
malformed-call self-repair, and every step logs `DECISION` / `ACTION` /
`OBSERVATION` events. With no key it stays off and the deterministic pipeline is
the whole assessment.

Prove the loop mechanics offline (no model, no Docker):

```powershell
python -m eval._brain_selftest
```

Hermes (Nous) and other OpenRouter models work as drop-in reasoning models via
`RECON_EVAL_AI_PROVIDER=openrouter` + `RECON_EVAL_AI_MODEL=<slug>`; DeepSeek is
the default because its strict-JSON adherence is the most reliable.

## Layout

```
eval/
  docker-compose.yml      # the 5-target lab
  targets.json            # registry: name -> url, service, ground-truth path
  targets/<name>/ground_truth.json
  lab.py                  # compose up/down + HTTP readiness polling
  scorer.py               # match findings -> scorecard -> diff  (pure)
  harness.py              # orchestrator: `python -m eval.harness`
  _selftest.py            # offline scorer proof: `python -m eval._selftest`
  scorecards/             # scorecard-<ts>.json + latest.json (generated)
  .state/                 # isolated eval.db (generated, disposable)
```

`scorecards/*.json` and `.state/` are regenerable run artifacts — add them to
`.gitignore` if you don't want them committed.
