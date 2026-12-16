# Bountrex

**Bountrex is an autonomous web application security assessment workspace.** It runs bounded, independent workers over explicitly authorized targets, captures HTTP traffic through a Docker-based mitmproxy, and reports evidence-backed DAST findings with steps for manual reproduction.

> Use only on systems you own or are explicitly authorized to test. Active checks send requests to the target. You are responsible for honoring the engagement rules and scope.

## What the assessment does

The Autonomous Pentester is the main workspace. Reconnaissance is used internally to build a test surface; the security report is limited to validated web findings.

- **Targets:** optional HackerOne or Bugcrowd engagement URL, or manually entered domains, subdomains, URLs, IPs, and CIDRs. CIDRs are expanded up to 256 addresses. Private and lab ranges require explicit opt-in.
- **Scope:** published program scope is re-fetched when a run starts. Out-of-scope assets and operator exclusions are enforced during testing. Manual subdomain expansion is opt-in; program scope expansion only includes hosts authorized by a published wildcard.
- **Workers:** each target receives an isolated assessment worker. Up to three workers run concurrently; additional targets queue. A parent assessment aggregates status, evidence, findings, and the final report.
- **Web discovery:** the native spider and Katana crawl JavaScript-enabled applications. Docker ffuf performs bounded common-path discovery, and Arjun discovers parameters on a small set of crawled endpoints.
- **Authenticated crawling:** optional test identities — a bearer token, cookies, or form-login credentials — let workers crawl behind authentication. Pages and forms reachable only while signed in are added to the test surface, and the assessment summarizes how many identities authenticated and how many pages sit behind login. State-changing links such as logout are discovered but not followed. Credentials are used only during the run and are never written to the stored results. JavaScript-rendered login flows are supported when Playwright is installed.
- **API spec import (OpenAPI / Postman):** paste an OpenAPI 3, Swagger 2, or Postman collection (JSON) when configuring a scope. Declared endpoints seed the crawler so documented routes are tested even when nothing on the live site links to them. The parser previews the endpoints, parameters, and likely-sensitive paths, and can pre-fill the target list from the spec's hosts. Seeding is scope-bound: each worker only follows imported endpoints on its own in-scope host, so the import can never push testing outside the authorized scope. JSON only — export YAML specs to JSON first.
- **Sandboxed script execution (Advanced profile):** in the Advanced Authorized profile, an AI-proposed helper script runs only inside an ephemeral, hardened Docker sandbox — never on the host. Each run has a read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, a non-root user, memory/CPU/PID limits and a hard timeout, and the container is removed on exit. Before anything starts, the script is refused if it references an out-of-scope host or matches a destructive-command denylist. There is no per-script approval prompt — the sandbox, scope gate and denylist are the controls. If Docker is unavailable the step is skipped, never run locally.
- **HTTP traffic:** the Docker toolbox includes mitmproxy. Bountrex captures scanner traffic and runs a curl baseline through the proxy; captured requests appear in the assessment workspace.
- **Activity and graphs:** review timestamped worker logs, command output, and an evidence-linked attack-surface graph. The methodology view charts tool yield and validated finding patterns across completed assessments.
- **Differential validation (baselines):** intrusive checks — reflected XSS, path traversal, and SQLi — compare each probe against a benign control request and record a structured baseline: status, length and timing deltas, and whether a marker was *introduced by the probe and absent at the baseline*. A finding is marked baseline-confirmed only when the differential is real, so a single lucky observation or dynamic-content jitter is not mistaken for a vulnerability. The comparison is attached to each finding's evidence and shown in the findings panel.
- **Findings:** only confirmed findings with an in-scope HTTP(S) endpoint, validation method, request and response evidence, and at least two reproduction steps enter the report. This gate is intended to reduce false positives; it cannot guarantee that every finding is correct. Unconfirmed signals remain out of the report.
- **Controls:** pause, resume, stop, and approval controls are available during an assessment. Intrusive validation requires operator approval by default.
- **Reports and exports:** download HTML, PDF, Markdown, or full assessment JSON, plus findings CSV/JSON or a ZIP bundle containing the reports, logs, graph, methodology, and finding evidence. Reports include request/response evidence, remediation, and manual reproduction steps.

Recon tools and observations support testing but are not themselves reported as vulnerabilities. The product does not promise an exhaustive assessment or zero false positives; review each finding and reproduce it before acting on it.

## Start the app

Python 3.10+ is required. Runtime dependencies are listed in [`requirements.txt`](requirements.txt). Docker is optional for the native checks and required for the bundled CLI tools and mitmproxy.

### Windows

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Open <http://127.0.0.1:7878>. On first launch, create the administrator account. Keep the app bound to localhost unless it is deployed behind separately configured access controls.

## Docker toolbox

The app can run without Docker, but Docker enables subfinder, httpx, Katana, ffuf, Arjun, nuclei, dalfox, interactsh, mitmproxy, and supporting tools. Build the image after a fresh install or after changing the toolbox packages:

```powershell
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml up -d
```

The app attempts to start the toolbox in the background. Tools run inside the `reconmaster-tools` container. mitmproxy listens on the toolbox's published port 8080 and sends scope-filtered flow records to the local app using a per-assessment token. This captures Bountrex's own assessment traffic; it is not a browser extension or a general-purpose user traffic proxy.

The toolbox writes a tool-version and readiness snapshot to Docker's log when it starts. Check its state and recent startup/health output with:

```powershell
docker compose -f docker/docker-compose.yml ps
docker compose -f docker/docker-compose.yml logs --tail 100
docker compose -f docker/docker-compose.yml logs --follow
docker exec reconmaster-tools install-tools.sh check
```

Docker logs cover container startup and health checks. Scan commands run as `docker exec` processes, so their live stdout, stderr, status, and duration appear in the assessment **Activity** panel and exported scan logs. Docker's local log files are capped at 10 MB per file with three files retained.

The Docker build supports trusted custom CA certificates in [`docker/certs/`](docker/certs/). See [`docker/certs/README.md`](docker/certs/README.md) if a corporate proxy or antivirus re-signs TLS traffic.

## Configure an engagement

1. Create or select a project.
2. In **Autonomous Pentester**, either enter a HackerOne/Bugcrowd engagement URL or provide manual targets.
3. For a bounty program, configure its read-only scope API credentials under **Settings → API Integrations**. Bountrex fetches scope again at start so changes to the preview cannot broaden authorization.
4. Review in-scope and excluded targets. Enable subdomain expansion only when the authorization permits it. Enable private ranges only for an authorized internal or lab assessment.
5. Optionally add **test identities** under the scope form — a bearer token, cookies, or form-login credentials — to crawl authenticated areas of the application. Identities are applied only during the run and are not stored with the assessment.
6. Start the assessment. Each target is assigned its own worker; the target queue shows queued, active, completed, stopped, or failed work.
7. Review captured HTTP traffic and validated DAST findings. Open a finding's **Manual reproduction** section for the request, response, and steps.
8. Use **Reports & exports** for HTML, PDF, Markdown, full JSON, findings CSV/JSON, or the complete ZIP bundle.

Settings include the default request rate and timeout, AI provider configuration, appearance, and whether intrusive validation requires approval. API credentials are encrypted at rest. Set `RECONMASTER_SECRET_KEY` to provide the encryption key through the environment, or let Bountrex create `instance/secret.key`. Set `RECONMASTER_DB` to use a different database file.

## AI Browser

**AI Browser** is a separate, single-target workspace. It drives a headless Chromium session with Playwright against one authorized URL, optionally creates a test account with the email you supply, and pauses so you can paste the OTP or verification link. It then crawls the authenticated application, asks the configured AI provider which safe checks are worth running, and treats the model's answer as hypotheses only. A finding appears only after a deterministic differential probe confirms it; everything else is withheld.

- Install the browser once: `venv\Scripts\python.exe -m playwright install chromium`
- The signup password is used for the run and is never written to the job state or the report.
- Only GET requests and benign form probes are sent. State-changing routes are skipped.
- The target must be in scope and you must tick the authorization checkbox.
- Download the Markdown report from the live panel when the run finishes.

## Project map

```text
app.py                         Flask API, authentication, report downloads
recon/autonomous_routes.py     Scope review and assessment controls
recon/autonomous_coordinator.py Per-target workers and aggregate assessment
recon/autonomous_engine.py     Scope guard, planning, DAST validation and evidence gate
recon/authcrawl.py             Test-identity sign-in and authenticated crawl
recon/browser_agent.py         Playwright crawl, OTP pause, AI check selection, confirmed probes
recon/browser_routes.py        AI Browser start/status/verify/stop endpoints
recon/apiimport.py             OpenAPI/Swagger/Postman spec import and endpoint seeding
recon/sandbox.py               Hardened Docker sandbox for AI-generated scripts
recon/baseline.py              Differential baseline-vs-probe comparison for validation
recon/validation.py            Finding evidence package, redaction and coverage summary
recon/intercept.py             mitmproxy lifecycle, flow storage and analysis
recon/intercept_routes.py      Authenticated flow ingestion and review endpoints
recon/attack_graph.py          Evidence-backed graph model
recon/methodology.py           Cross-assessment yield history and playbook
recon/exports.py               Report, finding, log, graph, and ZIP exports
recon/tools.py                 Docker tool orchestration and bounded tool wrappers
recon/report.py                HTML report data and rendering
docker/Dockerfile              Toolbox image
docker/install-tools.sh        Pinned/release CLI installation and health checks
static/app.js                  Workspace behavior and live assessment view
static/settings.js             Settings panels
templates/index.html            Workspace shell
```

## Development hygiene

The repository includes a pre-commit secret scanner. Install the hooks with `bash scripts/install-hooks.sh` on Linux/macOS, or `powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1` on Windows. To audit tracked files manually:

```bash
python scripts/secret_scan.py --all
```

For authorized testing only. Follow the target owner's written authorization, program scope, and rate limits.
