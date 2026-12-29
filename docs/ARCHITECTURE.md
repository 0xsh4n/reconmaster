# Architecture

How the pieces fit. For the agent loop see [AGENT.md](AGENT.md); for the lab see [EVAL.md](EVAL.md).

## High level

```
app.py  ──►  autonomous_routes  ──►  AutonomousCoordinator  ──►  AutonomousEngine (per target)
(Flask)       (scope review,          (per-target workers,        (scope guard → phase pipeline
              controls, exports)       aggregate assessment)        → validators → evidence gate)
                                                                         │
                                                        ReActBrain (react_brain.py) in the
                                                        advanced_authorized profile
```

One **coordinator** fans a run out to up to three concurrent **workers**, each an `AutonomousEngine` bound to one target. The engine walks a fixed lifecycle of phases (recon → discovery → analysis → targeted testing → evidence validation → reporting). The LLM is used for planning/analysis and, in the Advanced profile, for the targeted-testing **reasoning loop** — always inside the deterministic pipeline.

## The request → finding pipeline

1. **Scope guard** (`autonomous_engine.py`, `scope_filter.py`, `program_scope.py`) — targets are parsed and every host is checked for authorization. Published program scope is re-fetched at run start; exclusions and the private-range opt-in (`allow_private`) are enforced on every request and every reported finding.
2. **Discovery** — `spider.py` is a scope-aware master spider: it seeds from `robots.txt`/`sitemap.xml`, ingests OpenAPI/Swagger documents it reaches, mines URLs from JSON responses, and (active profiles) probes a high-signal path list behind a crawl-trap template guard — each pass toggleable from the launch form. Katana additionally crawls JS apps; `content.py` does bounded path discovery; `params.py`/Arjun find parameters; `apiimport.py` seeds documented routes from OpenAPI/Swagger/Postman; `authcrawl.py` crawls behind supplied identities.
3. **Probing & recon** — `active.py` (HTTP fingerprint, headers, CORS, forms), `passive.py`, `jsanalyzer.py`/`jslibs.py`, `nmap.py`/`nse.py`, `search.py`, `dorks.py`, `oob.py` (out-of-band canary).
4. **Validation** — `sqli.py`, XSS and traversal validators, and `authz_boundary_check` produce *deterministic* evidence. `baseline.py` runs each intrusive probe against a benign control and records status/length/timing deltas so jitter isn't mistaken for a vulnerability.
5. **Reasoning loop** (Advanced) — `react_brain.py` drives the `AutonomousExecutor` capability registry (incl. the native `http_get`) to form and test hypotheses, authenticate, and chain exploits; it ends with a synthesis pass that backs each confirmed finding with recorded request/response evidence.
6. **Evidence gate** — `_is_reportable_dast_candidate` admits a finding only if it is `confirmed`, on an in-scope HTTP(S) endpoint, with a validation method, request + response evidence, and ≥2 reproduction steps. Candidates that fail are downgraded and withheld.
7. **Report** — `validation.py` packages evidence (with redaction), `cvss.py` scores, `report.py`/`pdf_report.py`/`exports.py` render HTML/PDF/Markdown/JSON/CSV/ZIP. `attack_graph.py` builds the evidence-linked surface graph; `methodology.py` tracks cross-assessment yield.

## Proof model

A finding is only as trustworthy as its evidence:

- **Deterministic oracle** (a validator confirms the differential) → `confirmed`.
- **Agent-evidenced** (the reasoning loop recorded the request/response that demonstrates it, with reproduction) → `confirmed`, source `agentic-exploit-chain`.
- **Model-asserted only** (no recorded backing) → capped at `needs_manual_verification`, kept out of the report.

This is the same gate for the interactive workspace and the autonomous agent, and it's what the eval lab's false-positive rate measures.

## Safety model

- **Scope is authoritative** — enforced on requests *and* on the final report; a finding outside scope is dropped even if a capability surfaced it.
- **Sandboxed scripts** (`sandbox.py`) — AI-generated helper scripts run only in an ephemeral Docker sandbox: read-only root, all Linux capabilities dropped, `no-new-privileges`, non-root user, memory/CPU/PID limits, hard timeout, removed on exit. A scope check and a destructive-command denylist gate it before it starts; if Docker is absent the step is skipped, never run on the host.
- **Credentials** — test identities and signup passwords are used only during a run and never written to stored results or reports. Stored provider API keys are encrypted at rest (`secretbox.py`, `RECONMASTER_SECRET_KEY`).
- **Traffic capture** (`intercept.py`, `traffic.py`) — mitmproxy records only Bountrex's own scope-filtered assessment traffic, authenticated with a per-assessment token.

## Module index

| Area | Modules |
|---|---|
| App & routing | `app.py`, `autonomous_routes.py`, `browser_routes.py`, `intercept_routes.py` |
| Orchestration | `autonomous_coordinator.py`, `autonomous_engine.py`, `autonomous_memory.py`, `subagents.py` |
| Reasoning | `react_brain.py`, `ai.py`, `toolregistry.py` |
| Discovery | `spider.py`, `content.py`, `params.py`, `apiimport.py`, `authcrawl.py`, `urls.py`, `inventory.py` |
| Recon/probing | `active.py`, `passive.py`, `jsanalyzer.py`, `jslibs.py`, `nmap.py`, `nse.py`, `search.py`, `dorks.py`, `oob.py` |
| Validation | `sqli.py`, `baseline.py`, `validation.py`, `coverage_ledger.py`, `checklist.py`, `nucleigen.py` |
| Findings & reports | `findings.py`, `findings_store.py`, `cvss.py`, `report.py`, `pdf_report.py`, `exports.py`, `attack_graph.py`, `methodology.py`, `intel_summary.py` (run-level digest + exposures) |
| Browser agent | `browser_agent.py` |
| Infra | `tools.py` (Docker toolbox), `sandbox.py`, `intercept.py`, `traffic.py`, `store.py`, `accounts.py`, `pwhash.py`, `secretbox.py`, `appsettings.py`, `program_scope.py`, `scope_filter.py`, `utils.py` |
