# ReconMaster

**AI-assisted reconnaissance with a web console.** Enter a domain or IP, and
ReconMaster maps the attack surface with passive OSINT and light active probing,
builds a categorised Google-dork catalogue, and hands everything to a **DeepSeek**
analyst that summarises what it found and tells you **what to do next**.

> ⚠ **For authorized security testing only.** Run this only against systems you
> own or are explicitly permitted to test (e.g. an in-scope bug-bounty program).
> Active probing sends requests to the target. You are responsible for your use.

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
| **AI**      | DeepSeek | attack-surface summary, ranked observations, prioritised next steps, best dorks to run |

Passive-only mode touches nothing on the target — it uses DNS resolvers and
public OSINT APIs. Active probing is **non-destructive**: a connect scan, one
HTTP GET per scheme, a TLS handshake, and a robots.txt fetch. Nothing here sends
exploit payloads; the AI recommends next steps for a human to perform.

## Install

```powershell
python -m pip install -r requirements.txt
```

Python 3.9+. Dependencies: `Flask`, `requests`, `dnspython`, `python-whois`,
`tldextract`, `cryptography`.

## DeepSeek API key

The AI step needs a DeepSeek key ([platform.deepseek.com](https://platform.deepseek.com)).
Supply it any of three ways (checked in this order):

1. Paste it into the **web form** (held in memory for that scan only).
2. Set `DEEPSEEK_API_KEY` in your environment.
3. Copy `.env.example` to `.env` and put the key there.

The key is never logged or written to disk by ReconMaster. Everything else runs
fine without a key — you just won't get the AI analysis.

```powershell
Copy-Item .env.example .env
# then edit .env and paste your key
```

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

1. Enter an **authorized** domain (`example.com`) or IP (`192.0.2.10`).
2. Leave **Active probing** on for the full picture, or turn it off for
   passive-only OSINT.
3. (Optional) narrow the **ports**, e.g. `80,443,8080,8443`.
4. (Optional) paste your **DeepSeek key** and pick a model
   (`deepseek-chat` is fast; `deepseek-reasoner` thinks harder).
5. Hit **Run recon** and watch the progress steps. Results stream in live.
6. Download the **HTML report** (shareable, self-contained) or **JSON**
   (machine-readable, feeds other tools).

## Project layout

```
app.py                 Flask web console + orchestration + single-page UI
recon/
  utils.py             target parsing (domain vs IP), helpers
  passive.py           DNS, WHOIS, crt.sh/HackerTarget subs, ASN/GeoIP
  active.py            port scan, HTTP fingerprint, security headers, TLS, robots
  dorks.py             categorised Google-dork generator
  ai.py                DeepSeek client (analysis + next steps)
  report.py            HTML report + safe Markdown→HTML
  engine.py            phase orchestrator with live progress
requirements.txt
.env.example           DEEPSEEK_API_KEY template
run.bat                Windows one-click launcher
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
