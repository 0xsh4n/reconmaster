# Bountrex

**An AI-assisted recon platform with a web console.** Organise work into
**projects**, drive each scan with a **workflow** (full control over which
modules run), and watch it live: a Burp-style **HTTP traffic** history, an
**event log**, ranked findings, a Google-dork catalogue, live **search-engine
OSINT**, **URL intelligence** (historical URLs sorted into SQLi / XSS /
open-redirect / SSRF / LFI / SSTI / prototype-pollution / IDOR test buckets), an
optional **Docker toolbox** of ProjectDiscovery tools (subfinder, httpx, katana,
nuclei) + subcracker, and a multi-provider **AI analyst** (DeepSeek / OpenRouter /
Ollama / Sandbase) that summarises the attack surface and tells you **what to do next**.
It also **trains itself**: after every scan it records which modules paid off and
builds a ranked **methodology** to replay on the next target. Scans are saved to
a local database so history is browsable and re-exportable.

> ⚠ **For authorized security testing only.** Run this only against systems you
> own or are explicitly permitted to test (e.g. an in-scope bug-bounty program).
> Active probing sends requests to the target. You are responsible for your use.

---

## The console

A tabbed single-page app, with a **projects** sidebar and **scan history**:

- **New Scan** — one or more **targets** (domain, IP, CIDR range or URL; one per
  line or comma-separated), workflow preset, per-module checkboxes (full control),
  ports, TLS handling, and the AI provider. A CIDR is expanded to its hosts and
  the targets run as a queue, one at a time. An **SSRF guard** drops private,
  loopback, link-local (incl. the `169.254.169.254` metadata endpoint) and
  reserved addresses unless you tick *Include private / internal ranges* for an
  authorized lab.
- **Overview** — resolved IPs, DNS/WHOIS, subdomains, hosting/ASN, open ports,
  HTTP fingerprint, TLS, robots — with a stat bar.
- **Vulnerabilities** — the **evidence-driven assessment**: every signal
  (headers, CORS, cookies, TLS, exposed files, JS secrets & library CVEs, risky
  services, nuclei/dalfox/OOB) consolidated into one de-duplicated finding set,
  each with a **confidence** level (confirmed / high / needs-validation /
  informational), evidence, remediation, and **version-aware CVE correlation**.
  Filter by severity and confidence, expand any finding for its evidence, and see
  **finding history** across scans (new / recurring / changed / resolved). Export
  as CSV or JSON.
- **URLs** — historical URLs (Gau + OTX, with a Wayback CDX fallback; Katana
  URLs are folded in when Docker is up), probed at the configured request rate,
  and sorted into **vuln-test buckets**
  (SQLi / XSS / open-redirect / SSRF / LFI / SSTI / prototype-pollution / IDOR),
  plus **admin/login** pages, **JS files**, and interesting extensions. The **JS
  analyzer** mines JS files for secrets and endpoints; the **OOB** panel shows any
  interactsh callbacks (blind SSRF/SQLi). Also the live **search-engine OSINT**.
- **Dorks** — the categorised, one-click Google-dork catalogue.
- **Assets** — a per-asset index (target, subdomains, probed hosts, IPs) with a
  one-line summary each; click any asset for a **detail page** that consolidates
  everything known about it — addresses, open ports, HTTP probes, TLS, endpoints &
  parameters, exposures and findings — in one place.
- **Network** — dedicated **nmap** scanning (IP / IPv6 / CIDR / hostname) with
  named scan profiles (Quick Discovery, Standard/Full TCP, UDP, Service Enum, OS
  Detection, Comprehensive, Custom), a target/scope guard (private ranges refused
  unless explicitly allowed), the live command, parsed hosts/ports/services/OS,
  service→CVE correlation, and a persistent **network asset inventory** (filter +
  CSV export). Browse the installed **NSE script** library by category (with
  per-script safety + descriptions), select scripts or categories to run, and read
  structured script output with raw text preserved and a separate export —
  intrusive scripts require an explicit confirmation. **Local-network (ARP)
  discovery** finds layer-2 hosts by MAC, with an honest capability report: it
  detects the toolbox container's network mode, privileges and CAP_NET_RAW and
  states plainly that a bridge-networked container only sees the Docker network,
  not your physical LAN (and how to change that). A **network overview**
  dashboard sits on top: summary tiles (hosts, open ports, services, subnets, OS,
  exposed hosts), an SVG host map whose nodes are sized and shaded by open-port
  count (attack surface) and click through to filter the inventory, and a
  top-services breakdown — all theme-aware. Active scanning —
  authorized targets only.
- **Traffic** — every HTTP request the scanner made (method, URL, status, timing,
  size, type) — a live proxy-style history.
- **Exec** — live visibility into every external (Docker) tool command: the exact
  command, a live status (running / done / error / cancelled), streaming stdout,
  exit code and duration. **Stop** kills the running process promptly, not just at
  the next phase boundary.
- **Logs** — per-phase status plus a timestamped event log.
- **AI** — the analyst's write-up (summary, ranked observations, next steps).
- **Tools** — the **Docker toolbox** status (start/build it here), a **toolchain
  registry & health-check** that probes every CLI inside the container (installed?
  which version?), per-scan output from the containerised tools, plus the
  **learned methodology** playbook.

Navigation is URL-driven: the selected scan, tab and asset live in the address
(`#scan/<id>/<tab>`, `#scan/<id>/asset/<host>`), so views are bookmarkable and
shareable and the browser back/forward buttons work.

Three themes — light (**white / navy**), dark (**Dracula**) and **BackTrack**
(charcoal / restrained red) — cycle them in the top bar, or pick one plus a custom
**accent colour** in **Settings**. The UI is set in the **Ubuntu** font family.
The **Export** tab turns any finished scan into deliverables: a professional,
evidence-driven **HTML report** (executive summary with a severity breakdown,
then every finding with evidence, remediation and references — print it to a clean
light PDF with the browser's *Print → Save as PDF*), the same report as
**Markdown** or **JSON**, the **findings** as CSV/JSON, the five structured
**inventories** (assets, subdomains, technologies, endpoints, exposures) as CSV,
the methodology **checklist** as CSV, and a single **ZIP bundle** of all of them.

---

## Authentication & settings

The console requires sign-in. On first launch it forces you to **create an
administrator** — there are no default credentials. Sessions are server-side
(HTTP-only, SameSite-Strict cookie), state-changing requests carry a per-session
**CSRF token**, repeated bad logins are **rate-limited with a progressive lockout**,
and every API route and report download is protected. Passwords are hashed with
**Argon2id** (stdlib **scrypt** fallback when `argon2-cffi` is absent).

**Settings** (gear icon, top bar) centralises:

- **Appearance** — theme + accent colour (persisted).
- **AI** — default provider / model, AI on/off.
- **Scan** — default workflow, request rate, timeout.
- **API Integrations** (admin) — keys for the AI providers plus Shodan / Censys,
  **encrypted at rest** (the encryption key lives in `instance/secret.key`, outside
  the database — never commit it). Only a masked hint is ever shown; a **Test**
  button checks each credential. Stored keys are used by scans in place of env vars.
- **Account & Security** — change password, review and revoke active sessions.
- **Users** (admin) — add / remove users with `admin` or `user` roles.

Set `RECONMASTER_SECRET_KEY` to supply the encryption key via the environment
instead of the key file, and `RECONMASTER_DB` to point at a different database.

### Autonomous engagement scope

The Autonomous tab accepts HackerOne program URLs and Bugcrowd engagement URLs.
Add the corresponding read-only platform API credentials under **Settings → API
Integrations**. The app fetches and displays the published in-scope assets,
out-of-scope assets, and available exclusions, then fetches scope again when the
assessment starts. The platform scope is stored with the assessment so a resume
keeps the same boundaries. Unsupported asset types are shown for review and are
not automatically scanned. Docker-backed registered tools are used when Docker
is available; the autonomous workflow defaults to active controlled checks and
requires operator approval before intrusive validation.

---

## What it does

| Phase | Module | Details |
|-------|--------|---------|
| **Passive** | DNS | A/AAAA/MX/NS/TXT/CNAME/SOA/CAA + SPF/DMARC email-spoofing posture |
| **Passive** | WHOIS | registrar, org, dates, name servers, contacts |
| **Passive** | Cert transparency | subdomains from **crt.sh** + **HackerTarget** (no API keys) |
| **Passive** | ASN / GeoIP | hosting org, ASN, country, reverse DNS (ip-api.com) |
| **Active**  | Port scan | TCP connect scan of ~45 common ports + light banner grab |
| **Active**  | HTTP | status, title, server, tech fingerprint, redirects |
| **Active**  | Security headers | flags missing HSTS/CSP/X-Frame-Options/… and insecure cookies |
| **Active**  | TLS | issuer, validity, expiry, SAN, cipher (reads even broken certs) |
| **Active**  | robots.txt | disallowed paths + sitemap discovery |
| **OSINT**   | Search-engine | runs scoped DuckDuckGo recon queries and brings the result URLs back |
| **OSINT**   | Google dorks | 9 categories of ready-to-click scoped searches |
| **URLs**    | URL intel | Gau + OTX historical URLs (Wayback CDX fallback) + Katana crawl → rate-limited alive probe → vulnerability buckets + admin/JS/ext |
| **URLs**    | JS analyzer | fetches JS files and mines them for **secrets** (API keys, tokens, JWTs, private keys) and **endpoints** |
| **Docker**  | subfinder | ProjectDiscovery passive subdomain enumeration |
| **Docker**  | httpx | fast alive + title/tech/status probing of all hosts |
| **Docker**  | katana | JS-aware crawl with JavaScript endpoint extraction (`-jc -jsl -kf`); `.js` files and API routes mined from bundles fold into the vuln buckets + JS analyzer. Runs for domain, IP and URL targets |
| **Docker**  | nuclei | template-based vulnerability scan |
| **Docker**  | subcracker | [0xsh4n/subcracker](https://github.com/0xsh4n/subcracker) brute/mutation enum |
| **Docker**  | dalfox | active **XSS** scan of the XSS-parameter URLs |
| **Docker**  | OOB / interactsh | **blind SSRF / SQLi** via out-of-band callbacks — injects a unique marker per point and correlates any interaction back to it |
| **AI**      | DeepSeek / Ollama / Sandbase | attack-surface summary, ranked observations, prioritised next steps, best dorks to run |

Passive-only mode touches nothing on the target — it uses DNS resolvers and
public OSINT APIs. Active probing is **non-destructive**: a connect scan, one
HTTP GET per scheme, a TLS handshake, a robots.txt fetch, and alive-probing of
historical URLs. Nothing here sends exploit payloads; the bucketing just groups
URLs by *likely* bug class for a human (or nuclei) to test. The AI recommends
next steps for a human to perform.

The **Docker** modules are optional and only run when the toolbox container is
up. If Docker isn't installed, those modules skip cleanly and the rest of the
scan runs normally — the app never breaks because Docker is absent.

## Install

Python 3.10+. Dependencies: `Flask`, `requests`, `dnspython`, `python-whois`,
`tldextract`, `cryptography`, `truststore`. Runs on **Linux (incl. Kali)**,
**macOS** and **Windows** — the code is pure Python with no OS-specific calls.

Every feature (search, URL intel, JS analyzer, OOB, Docker orchestration,
methodology, the secret-scan hook) uses only `requests` + the standard library,
so `requirements.txt` is the complete runtime set — nothing else to install. The
external recon CLIs live in the Docker toolbox, not on the host. Optional
developer tooling (the `pre-commit` framework) is in `requirements-dev.txt`.

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

`run.bat` uses `.venv` automatically when it exists.

**Linux / Kali / macOS** — Debian-based distros (Kali included) mark the system
Python as *externally managed* (PEP 668), so install into a **virtualenv**:

```bash
cd reconmaster
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> **Seeing `ModuleNotFoundError: No module named 'recon'`?** That means Python was
> started from a different folder than the one holding the `recon/` package. Run
> the app from **inside the project directory** (`cd reconmaster` first), or use
> **`./run.sh`** (below) which does that for you. The app also puts its own folder
> on the import path, so simply `cd`-ing in and running it is enough. Also make
> sure the whole `recon/` folder actually copied across — it must sit next to
> `app.py`.

## AI providers

The AI analyst speaks the OpenAI chat-completions format, so you can point it at
any of these back-ends — pick one in the **AI provider** dropdown:

| Provider | Where it runs | Key | Default model |
|----------|---------------|-----|---------------|
| **DeepSeek** | cloud ([platform.deepseek.com](https://platform.deepseek.com)) | required | `deepseek-flash` |
| **OpenRouter** | cloud ([openrouter.ai](https://openrouter.ai/docs/quickstart)), 300+ models | required | `deepseek/deepseek-chat` |
| **Ollama** | **local**, on your machine | none | `qwen2.5:7b-instruct` |
| **Sandbase** | cloud ([sandbase.ai](https://www.sandbase.ai/console/keys)), 2000+ models | required | `deepseek/deepseek-v4-flash` |

**OpenRouter** is a single gateway to 300+ models (`vendor/model` slugs such as
`openai/gpt-4o-mini` or `anthropic/claude-3.5-haiku`) and returns the **exact
USD cost** of each call, which the live usage meter shows precisely rather than
as an estimate. Set its key as `OPENROUTER_API_KEY` or under **API Integrations**.

DeepSeek's current catalogue is `deepseek-flash` (V4.1-Flash — fast + cheap,
the default here) and `deepseek-v4-pro`; the model field offers these as a
picklist. These models default to *thinking* mode, which Bountrex disables so
the report stays tight and inexpensive.

For the cloud providers, supply the key any of three ways (checked in order):

1. Paste it into the **web form** (held in memory for that scan only).
2. Set the env var — `DEEPSEEK_API_KEY` or `SANDBASE_API_KEY`.
3. Copy `.env.example` to `.env` and put the key(s) there.

Keys are never logged or written to disk. Everything except the AI step runs
fine without any key.

```powershell
Copy-Item .env.example .env   # then edit .env and paste your key(s)
```

### Ollama (local, private — no key, no data leaves your box)

```powershell
# install Ollama from https://ollama.com, then:
ollama pull qwen2.5:7b-instruct
ollama serve          # usually already running as a service
```

Pick **Ollama — local** in the dropdown and run a scan. Any Ollama model works —
just type its name in the **Model** field. A remote Ollama host? Put its URL in
**Endpoint & TLS → Endpoint base URL** (e.g. `http://192.168.1.50:11434/v1`).

Bountrex calls Ollama's **native** API with reasoning disabled (`think:false`)
and keeps the model loaded for 30 min, so later scans skip the load.

**Model choice depends on your hardware:**

| Model | Quality here | Fits a 4 GB GPU? | Speed |
|-------|--------------|------------------|-------|
| `qwen3:4b` | good; reasons out loud (we disable that) | **yes** (~2.5 GB, full GPU offload) | fastest on a GTX 1650 |
| `qwen2.5:7b-instruct` *(default)* | clean, follows the format, directly useful | partly (~4.7 GB — spills to RAM) | slower on 4 GB; ideal with 6 GB+ |
| `qwen3:1.7b` / `llama3.2:3b` | lighter | yes | fastest, least capable |

**On a GTX 1650 (4 GB VRAM) / 8 GB RAM:** `qwen3:4b` fits entirely on the GPU and
is the fast local pick; the default `qwen2.5:7b-instruct` still runs but Ollama
offloads part of it to system RAM, so it's slower. Type whichever you prefer in
the **Model** field. Local inference with **no GPU** is slow (a few tokens/sec).
For fast, high-quality analysis, a cloud provider (**Sandbase**, or top up
**DeepSeek**) returns in seconds. Ollama is the private, free, offline option.

### Token usage & cost

The AI step is built to be **token-cheap**:

- the recon data is **aggressively trimmed and pruned** (null/empty fields
  dropped, long lists capped) and serialised as **compact JSON** (no whitespace),
- the system prompt is kept lean, and
- the output is capped (~1,100 tokens for cloud providers) with a "keep it tight"
  instruction — and **output is where most of the cost is**.

After each analysis the **AI tab shows the exact token usage** reported by the
provider — `total (prompt in · completion out)`. For **DeepSeek** it also shows
the **cache hit/miss** split and an **estimated cost in USD** for that call
(computed from [DeepSeek's list prices](https://api-docs.deepseek.com); it's an
estimate — off-peak discounts and rate changes apply, so confirm against your
DeepSeek dashboard). Ollama shows tokens and `free (local)`. The usage is saved
with the scan, so it's there when you re-open it from history.

## Docker toolbox (ProjectDiscovery tools, subcracker, shodan/censys)

The external CLIs run inside a single **`reconmaster-tools`** container so your
host only needs Docker — nothing to install on Windows. The container bundles
**subfinder, dnsx, httpx, katana, nuclei, gau, dalfox,
interactsh-client**, **[subcracker](https://github.com/0xsh4n/subcracker)**, and
the **shodan** / **censys** CLIs.

- **Auto-start:** when you run `python app.py`, it tries to bring the toolbox up
  in the background. The very first time you must **build** the image (it
  downloads prebuilt release binaries and pulls nuclei templates — a minute or
  two, no Go compiler needed):

  ```powershell
  docker compose -f docker/docker-compose.yml build
  ```

  After that it starts in seconds. You can also build/start it from the **Tools**
  tab (**⚙ Build + start**), or bring it up manually:

  ```powershell
  docker compose -f docker/docker-compose.yml up -d
  ```

- **Keys for shodan / censys** (optional) — set them in the host env or in
  `docker/.env`: `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`.
- **Rate control:** set **Target request rate** on the scan form (default 2
  requests/second, maximum 20). It controls URL alive probes, Subfinder, httpx,
  and Katana; it also lowers Gau's worker count. The HTTP probe honors one
  short `Retry-After` response before recording a 429 as rate-limited (waits up
  to 30 seconds; longer delays are recorded without an early retry).
- **No Docker? No problem.** Every Docker-backed module degrades gracefully: it
  logs *"toolbox not ready"* and skips, and the native modules (DNS, WHOIS,
  crt.sh subs, ports, HTTP/TLS, search, URL intel, AI) run as usual. The **Tools**
  tab shows the toolbox status and the exact build command when it isn't ready.

- **Health-check:** the toolchain is declared once in
  [`recon/toolregistry.py`](recon/toolregistry.py) (name, category, purpose,
  install method, version probe). The **Tools** tab runs a live health-check —
  which CLIs are installed and at what version — and the build fails fast if any
  tool is missing, because the final build step runs the same check:

  ```powershell
  docker exec reconmaster-tools install-tools.sh check
  ```
- **Reproducible builds:** [`install-tools.sh`](docker/install-tools.sh) installs
  prebuilt release binaries and is idempotent (re-running skips what's present;
  `FORCE=1` reinstalls). Pin any tool to a fixed release with `PIN_<TOOL>`, e.g.
  `PIN_NUCLEI=v3.3.0` — otherwise it tracks each project's latest release.

Run the **Bug bounty (Docker)** workflow to use everything, or tick individual
Docker modules in **Custom**.

### Build fails with `x509: certificate signed by unknown authority`

Your machine runs a TLS-intercepting proxy or antivirus that re-signs HTTPS with
its own root CA — the same thing `truststore` handles for the Python side. The
build container doesn't trust that CA, so the binary/pip/git downloads fail. Two
fixes:

- **Keep the build verified (preferred):** export your proxy/AV root CA and drop
  it into [`docker/certs/`](docker/certs/) as a `.crt` — see
  [docker/certs/README.md](docker/certs/README.md) for the Windows export steps —
  then rebuild normally.
- **Quick escape hatch:** skip TLS verification for the build's downloads (use
  only on a machine you trust):

  ```powershell
  docker compose -f docker/docker-compose.yml build --build-arg INSECURE_TLS=1
  ```

The default build is fully verified; `INSECURE_TLS` only loosens it when you ask.

## Active vulnerability testing

Three modules take the categorised URLs and actually probe them — only against
authorized assets:

- **JS analyzer** (built-in, no Docker) — fetches the discovered `.js` files and
  mines them for **secrets** (AWS/Google/GitHub/Stripe keys, JWTs, private keys,
  generic `api_key=`/`token=` assignments) and **endpoints/paths** (LinkFinder
  style). Secret matches are shown to you but **redacted** before they're handed
  to the AI, so they don't get echoed into a shared report.
- **dalfox XSS** (Docker) — runs [dalfox](https://github.com/hahwul/dalfox)
  against the **XSS** bucket URLs and reports confirmed parameters + PoCs.
- **OOB testing** (Docker, interactsh) — for **blind** bugs that leave no visible
  trace (blind SSRF, blind SQLi): it registers a throwaway interactsh payload
  domain, injects a **unique marker** per SSRF/redirect/LFI parameter (and a few
  request headers), fires the probes, then **correlates** any DNS/HTTP callback
  back to the exact URL + parameter that caused it. No callback ≠ proof of
  absence — it's a signal, surfaced on the **URLs** tab.

> These send crafted requests to the target. They are gated behind the Docker
> modules (except the JS analyzer) and the **Bug bounty** workflow — run them only
> where you're authorized.

## Self-training methodology

When a scan finishes — and when the program stops — Bountrex folds the result
into **`methodology.json`**: it tracks, per module, how often it actually
produced something (its *yield rate*), aggregates recurring signals (common open
ports, technologies, which vuln-param classes show up), and rebuilds a
**playbook** — an ordered, yield-ranked methodology it can replay on the next
target. Think of it as the tool learning from your engagements. See it on the
**Tools** tab under *Learned methodology*, or at `GET /api/methodology`.

## TLS interception (antivirus / corporate proxy)

If HTTPS on your machine is intercepted by AV or a corporate proxy, Python's
default CA bundle doesn't trust the interception root and cloud API calls fail
with `CERTIFICATE_VERIFY_FAILED`. Bountrex uses **`truststore`** to trust the
**OS certificate store** (where that root is installed), which fixes it with no
loss of security. If it still fails, tick **AI endpoint & TLS → Allow insecure
TLS for AI calls** as a fallback.

## Run

**Windows:**

```powershell
python app.py
```

**Linux / Kali / macOS:**

```bash
./run.sh            # chmod +x run.sh the first time
# or:  python3 app.py
```

Then open **http://127.0.0.1:7878**. Options (either platform):

```bash
python3 app.py --host 127.0.0.1 --port 8000
```

On Windows you can also just double-click **`run.bat`**; `run.sh` is the Linux/mac
equivalent and always launches from the project directory.

## Using it

1. **Create a project** (sidebar → **+ new**) and select it — scans are grouped
   and saved under it.
2. On **New Scan**, enter an **authorized** domain (`example.com`) or IP.
3. Pick a **workflow** — *Passive OSINT*, *Quick triage*, *Full recon*, or
   *Custom* — then tick/untick individual **modules** for full control.
4. (Optional) narrow the **ports**, choose an **AI provider**, and supply a key
   if a cloud provider needs one.
5. Hit **Run recon**. The **Overview**, **URLs**, **Traffic**, **Logs** and
   **AI** tabs fill in live; the scan is saved to **history** when it finishes.
6. Check the **Tools** tab for the Docker toolbox status and the learned
   methodology playbook.
7. Re-open any past scan from history, or download its **HTML report** /
   **JSON** from the top bar.

## Workflows & modules

A workflow is just a preset set of enabled modules — the UI also lets you flip
each one:

| Workflow | Runs |
|----------|------|
| **Passive OSINT** | DNS, WHOIS, subdomains, ASN/GeoIP, search, dorks, AI — no packets to the target |
| **Quick triage** | DNS, GeoIP, ports, HTTP, TLS, dorks, AI |
| **Full recon** | all built-in modules (no Docker): passive + active + search + URL intel + AI |
| **Bug bounty (Docker)** | everything, including the Docker tools (subfinder, httpx, katana, nuclei, subcracker) |
| **Custom** | exactly what you tick |

Modules: `dns`, `whois`, `subdomains`, `geo`, `ports`, `http`, `tls`, `robots`,
`search`, `dorks`, `url_intel`, `jsanalyze`, `ai` (built-in) + `pd_subfinder`,
`pd_httpx`, `pd_katana`, `nuclei`, `subcracker`, `dalfox`, `oob` (Docker).

## Project layout

```
app.py                 Flask REST API + serves the SPA
recon/
  utils.py             target parsing (domain vs IP), helpers
  passive.py           DNS, WHOIS, crt.sh/HackerTarget subs, ASN/GeoIP
  active.py            port scan, HTTP fingerprint, security headers, TLS, robots
  search.py            live DuckDuckGo recon-query OSINT (brings result URLs back)
  urls.py              URL intel — Gau/OTX gather, CDX fallback, paced alive probe, vuln buckets
  jsanalyzer.py        JS secret + endpoint mining (regex, no external tools)
  oob.py               out-of-band payload building + interactsh correlation
  dorks.py             categorised Google-dork generator
  tools.py             Docker toolbox orchestration (subfinder/httpx/katana/nuclei/dalfox/interactsh/…)
  methodology.py       self-training store — yield-ranked playbook (methodology.json)
  ai.py                multi-provider AI client — DeepSeek / Ollama / Sandbase
  report.py            HTML report + safe Markdown→HTML
  engine.py            phase orchestrator — module gates, event log, traffic
  store.py             SQLite persistence (projects + scans)
  traffic.py           HTTP traffic recorder (requests session hooks)
  workflows.py         workflow presets + per-module control
docker/
  Dockerfile           toolbox image (ProjectDiscovery tools, subcracker, shodan/censys)
  docker-compose.yml   reconmaster-tools service (auto-started by app.py)
templates/index.html   the single-page console (markup)
static/style.css       Dracula dark + white/navy light themes · Ubuntu font
static/app.js          SPA logic (projects, tabs, live polling, renderers)
requirements.txt
.env.example           DEEPSEEK_API_KEY / SANDBASE_API_KEY template
run.bat                Windows one-click launcher
run.sh                 Linux / macOS launcher (runs from the project dir)
reconmaster.db         SQLite store (created on first run; git-ignored)
methodology.json       learned methodology (created as scans run; git-ignored)
```

## Pre-commit security checks (secret / leak guard)

A recon tool's repo is exactly where you don't want to leak a key — and the scan
store (`reconmaster.db`) can hold *discovered* secrets. So the project ships a
**pre-commit hook that scans your staged changes and blocks the commit** if it
finds a secret/token leak or a sensitive file.

**Install it once** (per clone — hooks live in `.git/`, which isn't committed):

```bash
bash scripts/install-hooks.sh        # Linux / macOS / Kali
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1   # Windows
```

Now every `git commit` runs [`scripts/secret_scan.py`](scripts/secret_scan.py).
It blocks on:

- **Secret/token leaks** — AWS, Google, GitHub, GitLab, Slack, Stripe, SendGrid,
  OpenAI/DeepSeek (`sk-…`) keys, JWTs, private-key blocks, and generic
  `api_key = "…"` / `token: "…"` assignments with a real-looking value.
- **Sensitive files** — `.env`, `*.db` (the scan store), `methodology.json`,
  `*.pem`/`*.key`, `docker/.env`, SSH keys, `credentials`, … (`.env.example` is
  allowed).

```bash
python scripts/secret_scan.py --all   # audit the whole tree any time
```

False positive? Put `# pragma: allowlist secret` (or `gitleaks:allow`) on the
line. To bypass once (discouraged): `git commit --no-verify`.

**Prefer the [`pre-commit`](https://pre-commit.com) framework?** A
[`.pre-commit-config.yaml`](.pre-commit-config.yaml) is included that runs the
same scanner **plus [gitleaks](https://github.com/gitleaks/gitleaks)** and a few
standard safety hooks:

```bash
pip install -r requirements-dev.txt && pre-commit install
```

## Notes & limits

- Subdomains are discovered passively and **not** auto-scanned — that keeps the
  tool in-scope by default. The AI will recommend which ones to probe next.
- `crt.sh` can be slow or rate-limited; a scan still completes if a source times
  out (that source just returns nothing).
- The port scan is a connect scan of common ports only — it is a triage sweep,
  not a replacement for `nmap -p-`.
- Keep the console bound to `127.0.0.1` unless you have separately secured it.

## Extending

- **More tech signatures:** add to `TECH_SIGNATURES` / `BODY_SIGNATURES` in
  `recon/active.py`.
- **More dorks:** add entries to `DORK_CATALOG` in `recon/dorks.py`.
- **Different AI provider:** `recon/ai.py` uses the OpenAI-compatible
  chat-completions shape — swap the URL/model to retarget it.

## Disclaimer

This tool is provided for lawful, authorized security assessment and education.
Unauthorized scanning or dorking against systems you do not have permission to
test may violate computer-misuse laws and program rules. Use responsibly.
