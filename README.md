# Bountrex

**Bountrex (codebase name: ReconMaster) is an autonomous web-application security-assessment workspace.** It runs bounded workers over explicitly authorized targets, drives an AI reasoning loop that *exploits and proves* findings, captures HTTP traffic through a Docker-based mitmproxy, and reports evidence-backed DAST findings with manual-reproduction steps.

> ⚠️ **Authorized testing only.** Use Bountrex only on systems you own or are explicitly authorized to test. Active checks send real requests to the target. You are responsible for honoring the engagement's written authorization, scope, and rate limits.

---

## Two ways to use it

| | **Interactive workspace** | **Autonomous agent** |
|---|---|---|
| What | A Flask web UI for configuring and running assessments | A ReAct reasoning loop (observe → reason → act → reflect) that plans and exploits inside deterministic scaffolding |
| Entry | `python app.py` → <http://127.0.0.1:7878> | The **Advanced Authorized** profile, driven by a configured AI provider |
| Proof | Differential baselines + a strict evidence gate | Deterministic oracles + recorded request/response evidence; the model's word alone never promotes a finding |
| Measured by | — | The **eval lab** — a fixed set of vulnerable targets scored on `proven ÷ planted` with the false-positive rate driven toward zero |

Both share one engine (`recon/autonomous_engine.py`): scope guard, planning, DAST validation, and the evidence gate that decides what enters a report.

---

## Usage at a glance

A short tour of the web workspace. Full walkthrough: **[docs/USAGE.md](docs/USAGE.md)**.

**1. First run — create the administrator account.** There are no default credentials; the first account you create becomes the admin.

![First-run administrator setup](docs/screenshots/01-first-run.jpg)

**2. Configure an autonomous assessment.** Create a project, paste a bug-bounty program URL or manual targets, opt into in-scope subdomain discovery, add exclusions, authenticated test identities, or an OpenAPI/Postman spec, and skip any tools or phases before launch.

![Autonomous assessment configuration](docs/screenshots/02-autonomous-config.jpg)

**3. Point it at your AI provider.** Enable AI analysis, pick a default provider/model, and optionally route the Planner, Analysis, and Classifier roles to different models. Provider API keys live under API Integrations — never in the repo.

![AI provider and per-role model routing](docs/screenshots/03-ai-model-routing.jpg)

**4. Drive the AI Browser.** A Playwright Chromium agent runs AI-picked safe checks against an authorized target, optionally signing up and crawling authenticated — it pauses for you to supply any OTP or email-verification link.

![AI Browser authenticated crawl](docs/screenshots/04-ai-browser.jpg)

> Screens use the demo project `acme-demo-engagement`; targets shown are public test applications.

---

## Quickstart

Python 3.10+ is required. Docker is optional for the native checks but required for the bundled CLI tools and mitmproxy.

```powershell
# Windows
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

```bash
# Linux / macOS (Kali-friendly)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Or use the launchers: `run.bat` (Windows) / `./run.sh` (Linux/macOS) — they install deps and start the app.

Open <http://127.0.0.1:7878> and create the administrator account on first launch. Keep the app bound to localhost unless it sits behind separately configured access controls.

Full install, environment, and Docker-toolbox instructions: **[docs/SETUP.md](docs/SETUP.md)**.

---

## Documentation

| Doc | What's in it |
|---|---|
| **[docs/SETUP.md](docs/SETUP.md)** | Prerequisites, virtualenv install, `.env` / environment variables, the Docker toolbox, first-run admin, dev hooks |
| **[docs/USAGE.md](docs/USAGE.md)** | Running the interactive workspace: projects, engagement scope, test identities, profiles, controls, reports & exports, and the AI Browser |
| **[docs/AGENT.md](docs/AGENT.md)** | How the autonomous ReAct agent works — the loop, capabilities, authentication, the synthesis step, and the evidence-first proof model |
| **[docs/EVAL.md](docs/EVAL.md)** | The vulnerable-target lab + eval harness: the north-star metric, running a scorecard, and adding a target (Docker or hosted) |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | Component map, the request→finding pipeline, the validation/evidence gate, and the scope/sandbox safety model |
| [eval/README.md](eval/README.md) | Harness command reference (kept alongside the code) |

---

## What the assessment does

The autonomous pentester is the main workspace. Reconnaissance is used internally to build a test surface; the report is limited to **validated** web findings.

- **Targets** — a HackerOne/Bugcrowd engagement URL, or manual domains, subdomains, URLs, IPs, and CIDRs (expanded up to 256 addresses). Private and lab ranges require explicit opt-in.
- **Scope** — published program scope is re-fetched at run start; out-of-scope assets and operator exclusions are enforced throughout. Program-scope expansion only includes hosts authorized by a published wildcard.
- **Workers** — each target gets an isolated worker; up to three run concurrently, the rest queue. A parent assessment aggregates status, evidence, findings, and the report.
- **Discovery** — a native spider plus Katana crawl JS-enabled apps; Docker ffuf does bounded path discovery and Arjun finds parameters. OpenAPI/Swagger/Postman specs can seed the crawler (scope-bound).
- **Authenticated crawling** — optional test identities (bearer token, cookies, or form login) let workers reach pages behind sign-in. Credentials are used only during the run and never written to stored results.
- **Autonomous reasoning (Advanced profile)** — the ReAct brain forms hypotheses, fetches and inspects responses, authenticates when identities are supplied, and chains multi-step exploits; see [docs/AGENT.md](docs/AGENT.md).
- **Sandboxed script execution (Advanced profile)** — an AI-proposed helper script runs only inside an ephemeral, hardened Docker sandbox (read-only root, all caps dropped, `no-new-privileges`, non-root, resource/PID limits, hard timeout), gated by a scope check and a destructive-command denylist. If Docker is unavailable the step is skipped, never run on the host.
- **Differential validation** — intrusive checks (reflected XSS, path traversal, SQLi) compare each probe against a benign control and record status/length/timing deltas, so jitter isn't mistaken for a vulnerability.
- **Evidence gate** — only confirmed findings with an in-scope HTTP(S) endpoint, a validation method, request + response evidence, and ≥2 reproduction steps enter the report. This reduces false positives; it does not guarantee every finding is correct.
- **Traffic, graphs, reports** — captured scanner traffic, an evidence-linked attack-surface graph, a cross-assessment methodology view, and exports (HTML, PDF, Markdown, JSON, CSV, or a ZIP bundle).

Recon observations support testing but are never themselves reported as vulnerabilities. Bountrex does not promise an exhaustive assessment or zero false positives — review and reproduce each finding before acting on it.

---

## Project layout

```text
app.py                 Flask app: auth, routes, report downloads (port 7878)
recon/                 Engine, capabilities, validation, exports (see docs/ARCHITECTURE.md)
  autonomous_engine.py   Scope guard, phase pipeline, DAST validation, evidence gate
  react_brain.py         The ReAct reasoning loop (observe→reason→act→reflect)
  autonomous_coordinator.py  Per-target workers + aggregate assessment
  validation.py / baseline.py  Evidence packaging + differential proof
  sandbox.py             Hardened Docker sandbox for AI-generated scripts
  tools.py               Docker toolbox orchestration
eval/                  Vulnerable-target lab + scoring harness (docs/EVAL.md)
docker/                Toolbox image (subfinder, httpx, katana, ffuf, nuclei, mitmproxy, …)
docs/                  SETUP · USAGE · AGENT · EVAL · ARCHITECTURE
static/ templates/     Web workspace UI
scripts/               Pre-commit secret scanner + hook installers
```

---

## Development hygiene

The repo ships a pre-commit secret scanner. Install the hooks:

```bash
bash scripts/install-hooks.sh            # Linux/macOS
powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1   # Windows
```

Audit tracked files manually with `python scripts/secret_scan.py --all`.

**For authorized testing only. Follow the target owner's written authorization, program scope, and rate limits.**
