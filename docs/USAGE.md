# Usage — interactive workspace

How to run an assessment from the web UI. For install see [SETUP.md](SETUP.md); for the autonomous agent internals see [AGENT.md](AGENT.md).

> Active checks send real requests. Only test systems you own or are explicitly authorized to test.

## Configure an engagement

1. **Create or select a project.**
2. In **Autonomous Pentester**, either enter a HackerOne/Bugcrowd engagement URL or provide manual targets (domains, subdomains, URLs, IPs, CIDRs).
3. For a bounty program, add its read-only scope-API credentials under **Settings → API Integrations**. Scope is re-fetched at start, so editing the preview cannot broaden authorization.
4. **Review in-scope and excluded targets.** Enable subdomain expansion only when authorization permits it. Enable private/lab ranges only for an authorized internal or lab assessment (`allow_private`).
5. Optionally add **test identities** (see below) to crawl and test authenticated areas.
6. **Start the assessment.** Each target gets its own worker; the queue shows queued / active / completed / stopped / failed work.
7. Review captured traffic and validated findings. Open a finding's **Manual reproduction** section for the request, response, and steps.
8. Use **Reports & exports** for HTML, PDF, Markdown, full JSON, findings CSV/JSON, or the complete ZIP bundle.

## Assessment profiles

The profile sets how intrusive the engine may be:

| Profile | Behavior |
|---|---|
| `passive` | Passive recon only; no intrusive probes. |
| `active_controlled` | Active discovery and validators; intrusive validation requires operator approval by default. |
| `advanced_authorized` | Unlocks the **autonomous reasoning loop** and the **sandboxed script step**. Use only with explicit authorization. Requires a configured AI provider. |

## Test identities (authenticated testing)

Add identities under the scope form so workers can reach pages behind sign-in:

- **Bearer token** or **cookies** — applied directly to requests.
- **Form login** — `login_url`, the username/password and their field names.

Identities are applied **only during the run** and are never written into the stored results or the report. Pages and forms reachable only while signed in are folded into the test surface; the assessment summarizes how many identities authenticated and how many pages sit behind login. State-changing links (e.g. logout) are discovered but not followed. JS-rendered login flows work when Playwright's browser is installed.

When the autonomous agent runs with identities present, it can also authenticate itself and chain authenticated exploits — see [AGENT.md](AGENT.md).

## API spec import (OpenAPI / Postman)

Paste an OpenAPI 3, Swagger 2, or Postman collection (JSON) when configuring a scope. Declared endpoints seed the crawler so documented routes are tested even when nothing on the live site links to them. The parser previews endpoints, parameters, and likely-sensitive paths, and can pre-fill the target list from the spec's hosts. Seeding is scope-bound: a worker only follows imported endpoints on its own in-scope host. Export YAML specs to JSON first.

## Controls

Pause, resume, stop, and approval controls are available during a run. In `active_controlled`, intrusive validation requires operator approval by default (toggle in Settings).

## Reports & exports

Every report includes request/response evidence, remediation, and manual reproduction steps. Only findings that pass the evidence gate (in-scope HTTP(S) endpoint, validation method, request + response evidence, ≥2 reproduction steps) appear; unconfirmed signals are withheld. Exports: HTML, PDF, Markdown, full assessment JSON, findings CSV/JSON, or a ZIP bundle (reports + logs + graph + methodology + evidence).

## AI Browser

**AI Browser** is a separate, single-target workspace. It drives a headless Chromium session (Playwright) against one authorized URL, optionally creates a test account with an email you supply, and pauses so you can paste the OTP or verification link. It then crawls the authenticated app, asks the configured AI provider which safe checks are worth running, and treats the answer as **hypotheses only** — a finding appears only after a deterministic differential probe confirms it.

- Install the browser once: `python -m playwright install chromium`
- The signup password is used for the run and never written to job state or the report.
- Only GET requests and benign form probes are sent; state-changing routes are skipped.
- The target must be in scope and you must tick the authorization checkbox.
- Download the Markdown report from the live panel when the run finishes.

## Settings

Default request rate and timeout, AI provider configuration, appearance, and whether intrusive validation requires approval. Stored API credentials are encrypted at rest (see `RECONMASTER_SECRET_KEY` in [SETUP.md](SETUP.md)).
