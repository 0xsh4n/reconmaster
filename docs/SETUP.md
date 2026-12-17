# Setup

Install and configure Bountrex. For day-to-day use see [USAGE.md](USAGE.md); for the eval lab see [EVAL.md](EVAL.md).

## Prerequisites

- **Python 3.10+**
- **Docker** (optional) — the app runs without it, but Docker enables the bundled CLI tools (subfinder, httpx, Katana, ffuf, Arjun, nuclei, dalfox, interactsh) and the mitmproxy traffic capture. The sandboxed script step and the eval lab also need Docker.
- An **AI provider key** (optional, but required for the autonomous agent) — DeepSeek, OpenRouter, Sandbase, or a local Ollama.

## 1. Install

Clone the repo, then create a virtualenv and install dependencies.

```powershell
# Windows
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

```bash
# Linux / macOS (Kali/Debian: a venv avoids the PEP 668 "externally managed" error)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Runtime dependencies are pinned in [`requirements.txt`](../requirements.txt); development extras (linting, hooks) are in [`requirements-dev.txt`](../requirements-dev.txt).

Playwright is a dependency but its browser is installed separately — only needed for JS-rendered authenticated crawls and the AI Browser:

```bash
python -m playwright install chromium
```

## 2. Run

```bash
python app.py                 # http://127.0.0.1:7878
python app.py --port 8000     # choose a port
python app.py --host 0.0.0.0  # bind beyond localhost (only behind access controls)
```

Or use the launchers, which install deps then start the app: `run.bat` (Windows), `./run.sh` (Linux/macOS). Both run from the repo root so the `recon` package is always importable.

On first launch, open the URL and **create the administrator account**. Keep the app on localhost unless it is deployed behind separately configured access controls.

## 3. Environment variables

Copy `.env.example` to `.env` and fill in what you use. Keys are read at startup and used only for the AI analysis step — they are never logged or written into stored results.

| Variable | Purpose |
|---|---|
| `DEEPSEEK_API_KEY` | DeepSeek provider (the default brain for the autonomous agent) |
| `OPENROUTER_API_KEY` | OpenRouter gateway (300+ models; returns exact USD cost per call) |
| `SANDBASE_API_KEY` | Sandbase provider |
| `RECONMASTER_SECRET_KEY` | Encryption key for stored API credentials. If unset, Bountrex generates `instance/secret.key` |
| `RECONMASTER_DB` | Path to the SQLite database file (defaults to `reconmaster.db`). Bind this **before** anything imports `recon.*` |

Ollama needs no key — run `ollama serve` and `ollama pull <model>`.

AI providers can also be configured in the UI under **Settings → AI**; stored API credentials are encrypted at rest with the key above.

## 4. Docker toolbox

The toolbox image bundles the external CLIs and mitmproxy. Build it after a fresh install or after changing toolbox packages:

```powershell
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml up -d
```

The app also tries to start the toolbox in the background. Tools run inside the `reconmaster-tools` container via `docker exec`; their live stdout/stderr/status/duration appear in the assessment **Activity** panel. mitmproxy listens on the toolbox's published port 8080 and sends scope-filtered flow records back to the app with a per-assessment token — it captures Bountrex's own traffic, not general browser traffic.

Inspect the toolbox:

```powershell
docker compose -f docker/docker-compose.yml ps
docker compose -f docker/docker-compose.yml logs --tail 100
docker exec reconmaster-tools install-tools.sh check
```

If a corporate proxy or antivirus re-signs TLS, drop its root CA into [`docker/certs/`](../docker/certs/) before building — see [`docker/certs/README.md`](../docker/certs/README.md).

## 5. Development hooks

Install the pre-commit secret scanner:

```bash
bash scripts/install-hooks.sh                                        # Linux/macOS
powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1   # Windows
```

Audit all tracked files on demand: `python scripts/secret_scan.py --all`.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'recon'`** — run from the repo root (the launchers do this for you).
- **pip fails on Kali/Debian ("externally managed")** — use a virtualenv (step 1); don't install into the system Python.
- **Tools show as unavailable** — the toolbox image isn't built or Docker isn't running (step 4). The app degrades gracefully: native checks still run.
- **`getaddrinfo failed` in logs** — a recon component couldn't resolve a host; it's non-fatal and the run continues.
