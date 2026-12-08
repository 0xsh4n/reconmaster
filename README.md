# ReconMaster

**An AI-assisted recon platform with a web console.** Organise work into
**projects**, drive each scan with a **workflow** (full control over which
modules run), and watch it live: a Burp-style **HTTP traffic** history, an
**event log**, ranked findings, a Google-dork catalogue, and a multi-provider
**AI analyst** (DeepSeek / Ollama / Sandbase) that summarises the attack surface
and tells you **what to do next**. Scans are saved to a local database so history
is browsable and re-exportable.

> ⚠ **For authorized security testing only.** Run this only against systems you
> own or are explicitly permitted to test (e.g. an in-scope bug-bounty program).
> Active probing sends requests to the target. You are responsible for your use.

---

## The console

A tabbed single-page app, with a **projects** sidebar and **scan history**:

- **New Scan** — target, workflow preset, per-module checkboxes (full control),
  ports, TLS handling, and the AI provider.
- **Overview** — resolved IPs, DNS/WHOIS, subdomains, hosting/ASN, open ports,
  HTTP fingerprint, TLS, robots — with a stat bar.
- **Dorks** — the categorised, one-click Google-dork catalogue.
- **Traffic** — every HTTP request the scanner made (method, URL, status, timing,
  size, type) — a live proxy-style history.
- **Logs** — per-phase status plus a timestamped event log.
- **AI** — the analyst's write-up (summary, ranked observations, next steps).

Light (white/blue) and dark (Dracula) themes — toggle in the top bar. Download a
self-contained **HTML report** or **JSON** for any scan, past ones included.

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
| **OSINT**   | Google dorks | 9 categories of ready-to-click scoped searches |
| **AI**      | DeepSeek / Ollama / Sandbase | attack-surface summary, ranked observations, prioritised next steps, best dorks to run |

Passive-only mode touches nothing on the target — it uses DNS resolvers and
public OSINT APIs. Active probing is **non-destructive**: a connect scan, one
HTTP GET per scheme, a TLS handshake, and a robots.txt fetch. Nothing here sends
exploit payloads; the AI recommends next steps for a human to perform.

## Install

```powershell
python -m pip install -r requirements.txt
```

Python 3.10+. Dependencies: `Flask`, `requests`, `dnspython`, `python-whois`,
`tldextract`, `cryptography`, `truststore`.

## AI providers

The AI analyst speaks the OpenAI chat-completions format, so you can point it at
three back-ends — pick one in the **AI provider** dropdown:

| Provider | Where it runs | Key | Default model |
|----------|---------------|-----|---------------|
| **DeepSeek** | cloud ([platform.deepseek.com](https://platform.deepseek.com)) | required | `deepseek-chat` |
| **Ollama** | **local**, on your machine | none | `qwen2.5:7b-instruct` |
| **Sandbase** | cloud ([sandbase.ai](https://www.sandbase.ai/console/keys)), 2000+ models | required | `deepseek/deepseek-v4-flash` |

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

ReconMaster calls Ollama's **native** API with reasoning disabled (`think:false`)
and keeps the model loaded for 30 min, so later scans skip the load.

**Model choice on CPU-only machines matters a lot:**

| Model | Quality here | Speed (CPU-only) |
|-------|--------------|------------------|
| `qwen2.5:7b-instruct` *(default)* | clean, follows the format, directly useful | slow — ~4–7 min |
| `qwen3:4b` | faster tokens, but "reasons out loud" and truncates | ~2–4 min, rambly |
| `qwen3:1.7b` / `llama3.2:3b` | lighter | fastest local option |

Local inference with **no GPU** is inherently slow (a few tokens/sec). If you
want fast, high-quality analysis, a cloud provider (**Sandbase**, or top up
**DeepSeek**) returns in seconds. Ollama is the private, free, offline option.

## TLS interception (Kaspersky / corporate proxy)

If HTTPS on your machine is intercepted by AV or a corporate proxy, Python's
default CA bundle doesn't trust the interception root and cloud API calls fail
with `CERTIFICATE_VERIFY_FAILED`. ReconMaster uses **`truststore`** to trust the
**OS certificate store** (where that root is installed), which fixes it with no
loss of security. If it still fails, tick **AI endpoint & TLS → Allow insecure
TLS for AI calls** as a fallback.

## Run

```powershell
python app.py
```

Then open **http://127.0.0.1:7878**. Options:

```powershell
python app.py --host 127.0.0.1 --port 8000
```

On Windows you can also just double-click **`run.bat`**.

## Using it

1. **Create a project** (sidebar → **+ new**) and select it — scans are grouped
   and saved under it.
2. On **New Scan**, enter an **authorized** domain (`example.com`) or IP.
3. Pick a **workflow** — *Passive OSINT*, *Quick triage*, *Full recon*, or
   *Custom* — then tick/untick individual **modules** for full control.
4. (Optional) narrow the **ports**, choose an **AI provider**, and supply a key
   if a cloud provider needs one.
5. Hit **Run recon**. The **Overview**, **Traffic**, **Logs** and **AI** tabs
   fill in live; the scan is saved to **history** when it finishes.
6. Re-open any past scan from history, or download its **HTML report** /
   **JSON** from the top bar.

## Workflows & modules

A workflow is just a preset set of enabled modules — the UI also lets you flip
each one:

| Workflow | Runs |
|----------|------|
| **Passive OSINT** | DNS, WHOIS, subdomains, ASN/GeoIP, dorks, AI — no packets to the target |
| **Quick triage** | DNS, GeoIP, ports, HTTP, TLS, dorks, AI |
| **Full recon** | everything |
| **Custom** | exactly what you tick |

Modules: `dns`, `whois`, `subdomains`, `geo`, `ports`, `http`, `tls`, `robots`,
`dorks`, `ai`.

## Project layout

```
app.py                 Flask REST API + serves the SPA
recon/
  utils.py             target parsing (domain vs IP), helpers
  passive.py           DNS, WHOIS, crt.sh/HackerTarget subs, ASN/GeoIP
  active.py            port scan, HTTP fingerprint, security headers, TLS, robots
  dorks.py             categorised Google-dork generator
  ai.py                multi-provider AI client — DeepSeek / Ollama / Sandbase
  report.py            HTML report + safe Markdown→HTML
  engine.py            phase orchestrator — module gates, event log, traffic
  store.py             SQLite persistence (projects + scans)
  traffic.py           HTTP traffic recorder (requests session hooks)
  workflows.py         workflow presets + per-module control
templates/index.html   the single-page console (markup)
static/style.css       Dracula dark + white/blue light themes
static/app.js          SPA logic (projects, tabs, live polling, renderers)
requirements.txt
.env.example           DEEPSEEK_API_KEY / SANDBASE_API_KEY template
run.bat                Windows one-click launcher
reconmaster.db         SQLite store (created on first run; git-ignored)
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
