# The eval lab

A fixed set of deliberately-vulnerable targets with ground-truth bug lists, plus a harness that points the **real** engine at each and prints a scorecard. This is how every change to the engine or the agent is measured. Lives in [`eval/`](../eval/); a command reference sits in [eval/README.md](../eval/README.md).

## Why

You can't improve what you can't measure. The north-star metric is, on this lab:

- **`proven ÷ planted`** climbs, and
- the **false-positive rate** trends toward zero,

re-measured on every change. The harness writes a timestamped scorecard, diffs it against the previous one, and **exits non-zero on a regression** — so it doubles as a CI gate.

## Targets

Registered in [`eval/targets.json`](../eval/targets.json). Each has a `name`, `surface`, a `base_url`, a `ready_path` to poll, and a `ground_truth` file.

| Target | Surface | How it runs |
|---|---|---|
| juice-shop, dvwa, webgoat | web | Docker (loopback ports 8081–8083) |
| vampi | api | Docker (8084) |
| dvga | graphql | Docker (8085) |
| peopleflow | web | **Hosted** (external origin; no Docker) |

Docker targets come up via `eval/docker-compose.yml`. A target with `"hosted": true` runs on an external origin — the harness skips `docker compose up` for it and only polls readiness.

## Ground truth

Each target has `eval/targets/<name>/ground_truth.json` listing the planted bugs. A bug record:

```json
{
  "id": "pf-idor-employee",
  "name": "IDOR/BOLA — GET /api/employees/{id} reveals any record",
  "wstg": "WSTG-ATHZ-04", "cwe": "CWE-639",
  "category": "api security",
  "endpoint_match": ["api/employees/"],
  "auth_required": true,
  "baseline_expected": false,
  "detectable_by": ["brain", "authz_boundary_check"],
  "note": "..."
}
```

- `category` must match the scorer's vocabulary (`eval/scorer.py`): `sql injection`, `cross-site scripting`, `path traversal`, `api security`, `information disclosure`, `cors misconfiguration`, `security misconfiguration`, `cookie security`, … Synonyms are grouped into equivalence classes, so an IDOR surfacing under "api security" still matches.
- `endpoint_match` are path tokens; a finding matches if its endpoint contains one **and** the category class lines up.
- `baseline_expected: true` means a deterministic run (no model) should find it; most require the reasoning loop, so they're `false`.
- A ground-truth file may also carry an `expected_absent` list — intentional **true negatives** (e.g. PeopleFlow's A03/A08/A10-cmdinjection). A "confirmed" finding for one of those is a false positive, documented so it can be spotted.

## Running a scorecard

The harness isolates its database (`eval/.state/eval.db` via `RECONMASTER_DB`, set before any `recon.*` import) so the product database is untouched.

```powershell
# Deterministic baseline (no model) — brings the Docker lab up, scores all targets
python -m eval.harness

# One target, assume it's already up
python -m eval.harness --targets vampi --no-up

# Autonomous run with a model (the agent path)
$env:RECON_EVAL_AI_PROVIDER="deepseek"; $env:RECON_EVAL_AI_MODEL="deepseek-chat"
python -m eval.harness --profile advanced_authorized --targets peopleflow --no-up --budget 900

# Sanity: validate config / ground truth without running the engine
python -m eval.harness --dry-run
```

Flags: `--targets a,b`, `--no-up`, `--down`, `--dry-run`, `--profile`, `--budget <s>`, `--db <path>`, `--skip-docker-tools`.

For a focused hosted-target ReAct run, `--skip-docker-tools` skips container-backed crawlers and parameter enumerators while keeping the native scope-aware crawl and reasoning loop.

The AI key is resolved from `RECON_EVAL_AI_KEY` / `RECON_EVAL_AI_PROVIDER` / `RECON_EVAL_AI_MODEL` / `RECON_EVAL_AI_BASE_URL`, or — when unset — from the app's stored settings via a subprocess (`eval/_resolve_ai.py`) so the key never passes through logs. Scorecards land in `eval/scorecards/` (`scorecard-<ts>.json` + `latest.json`).

## Self-tests (offline, no Docker, no model)

```powershell
python -m eval._selftest        # scorer logic (found/proven/missed/FP, north-star, diff)
python -m eval._brain_selftest  # ReAct loop with a fake model + fake executor
```

## Adding a target

1. Register it in `eval/targets.json`. For a Docker target add a service to `eval/docker-compose.yml`; for a hosted one set `"hosted": true` and the external `base_url`.
2. Write `eval/targets/<name>/ground_truth.json` (schema above). Map each planted bug to a scorer category + WSTG/CWE + `endpoint_match`.
3. For authenticated bugs, add `test_identities` on the target (name, role, email/username, password, `login_url`, field names). The harness forwards them to the engine's scope, and the agent authenticates with them.
4. Validate with `--dry-run`, then run.

PeopleFlow (`eval/targets/peopleflow/`) is the worked example of a hosted, auth-driven target.

## Known caveat — cross-port contamination (Docker targets)

All Docker targets share `127.0.0.1` and differ only by port, but the engine scopes by **host**. In a full-lab run the agent can wander onto a neighbouring target's port (e.g. "find" Juice Shop's bug while assessing DVWA), inflating false positives. Until the scorer is made authority-scoped (match findings only on the target's `host:port`) or targets are run one container at a time, prefer **single-target** Docker runs, or compare per-target lines rather than the aggregate. Hosted targets (PeopleFlow) are on their own origin and are unaffected.
