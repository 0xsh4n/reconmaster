"""AI recon analyst — multi-provider, OpenAI-compatible chat completions.

Supports:
  * DeepSeek   — https://api.deepseek.com            (key required)
  * Ollama     — local models, e.g. qwen3:4b         (no key, runs on your box)
  * Sandbase   — https://api.sandbase.ai/v1          (key required, 2000+ models)
  * OpenRouter — https://openrouter.ai/api/v1        (key required, 300+ models;
                 returns the EXACT USD cost of each call in usage.cost)

They all speak the OpenAI chat-completions shape, so one code path drives them.
The API key is never logged or persisted.

TLS note: on machines whose HTTPS is intercepted by AV/proxy software,
certificate verification against the default CA bundle fails. We inject the OS
trust store via ``truststore`` so Python trusts the locally installed
interception root; a per-call ``verify_tls=False`` is the fallback.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess

import requests

from .jsanalyzer import SEVERITY_RANK

# --- Use the operating-system trust store so locally-installed roots (incl.
# --- corporate / AV TLS-interception roots) are trusted. Safe to call twice.
try:
    import truststore

    truststore.inject_into_ssl()
    _TRUSTSTORE = True
except Exception:  # pragma: no cover
    _TRUSTSTORE = False


PROVIDERS = {
    "deepseek": {
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com",
        # Current DeepSeek-V4.1 catalogue (per api-docs.deepseek.com):
        #   deepseek-flash   -> DeepSeek-V4.1-Flash-1017 (fast + cheap; our default)
        #   deepseek-v4-pro  -> DeepSeek-V4-Pro-0813 (higher quality)
        # Legacy deepseek-chat / deepseek-reasoner (and deepseek-v4-flash) are
        # still accepted. These models default to THINKING mode ON — we disable it
        # below so recon output stays tight and cheap.
        "default_model": "deepseek-flash",
        "models": ["deepseek-flash", "deepseek-v4-pro", "deepseek-chat", "deepseek-reasoner"],
        "needs_key": True,
        "key_env": "DEEPSEEK_API_KEY",
        "timeout": 120.0,
        # Output is the dominant cost; a tight cap keeps spend low. ~1100 tokens
        # is plenty for the concise report the prompt asks for.
        "max_tokens": 1100,
    },
    "ollama": {
        "label": "Ollama (local)",
        "base_url": "http://localhost:11434/v1",
        # qwen2.5-instruct follows the format cleanly and doesn't "reason out
        # loud" like qwen3 does on CPU; it is slower but far more usable here.
        "default_model": "qwen2.5:7b-instruct",
        "models": ["qwen2.5:7b-instruct", "qwen3:4b", "qwen3:1.7b",
                   "llama3.2:3b", "mistral:7b-instruct"],
        "needs_key": False,
        "key_env": None,
        "timeout": 600.0,
        # CPU-only boxes generate a few tok/s; cap output so it finishes in time.
        "max_tokens": 700,
    },
    "sandbase": {
        "label": "Sandbase",
        "base_url": "https://api.sandbase.ai/v1",
        "default_model": "deepseek/deepseek-v4-flash",
        "models": ["deepseek/deepseek-v4-flash", "deepseek/deepseek-chat",
                   "openai/gpt-4o-mini", "anthropic/claude-3.5-haiku"],
        "needs_key": True,
        "key_env": "SANDBASE_API_KEY",
        "timeout": 180.0,
        "max_tokens": 1100,
    },
    "token_router": {
        "label": "Token Router (free models)",
        "base_url": "https://api.tokenrouter.ai/v1",
        "default_model": "anthropic/claude-3.5-haiku",
        "models": ["anthropic/claude-3.5-haiku", "openai/gpt-4o-mini", "google/gemini-flash"],
        "needs_key": True,
        "key_env": "TOKEN_ROUTER_API_KEY",
        "timeout": 120.0,
        "max_tokens": 1100,
    },
}
DEFAULT_PROVIDER = "deepseek"
# Kept for backwards compatibility with earlier callers.
DEFAULT_MODEL = PROVIDERS[DEFAULT_PROVIDER]["default_model"]
PROMPT_VERSION = "2026.12.1"

PROVIDERS["openai"] = {
    "label": "OpenAI-compatible",
    "base_url": "https://api.openai.com/v1",
    "default_model": "gpt-4o-mini",
    "models": ["gpt-4o-mini", "gpt-4o", "o3-mini"],
    "needs_key": True,
    "key_env": "OPENAI_API_KEY",
    "timeout": 120.0,
    "max_tokens": 1200,
}

PROVIDERS["openrouter"] = {
    "label": "OpenRouter",
    # OpenAI-compatible gateway to 300+ models. The base already carries /v1,
    # so chat completions resolve to .../api/v1/chat/completions.
    "base_url": "https://openrouter.ai/api/v1",
    # Popular, low-cost default; any valid "vendor/model" slug may be entered.
    "default_model": "deepseek/deepseek-chat",
    "models": [
        "deepseek/deepseek-chat",
        "openai/gpt-4o-mini",
        "anthropic/claude-3.5-haiku",
        "google/gemini-flash-1.5",
        "meta-llama/llama-3.1-8b-instruct",
    ],
    "needs_key": True,
    "key_env": "OPENROUTER_API_KEY",
    "timeout": 120.0,
    "max_tokens": 1100,
}
# --------------------------------------------------------------------------- #
# Local coding-agent "brains" (transport = cli).                               #
# Instead of an HTTP chat-completions endpoint, these shell out to a locally    #
# installed agent CLI running in a non-interactive / print mode and read its    #
# stdout as the completion. They need NO API key (the CLI uses its own local    #
# auth), so no secret ever passes through this process, and they bring a much   #
# stronger reasoning engine to the ReAct brain. Each `cmd` is the base argv;    #
# the prompt is piped on stdin unless the argv contains the literal "{prompt}", #
# and `{model}` / the model_flag inject a model when one is chosen. Override a   #
# command entirely with env RECONMASTER_<PROVIDER>_CMD (shlex-split).           #
# --------------------------------------------------------------------------- #
PROVIDERS["claude_code"] = {
    "label": "Claude Code (local CLI)",
    "transport": "cli",
    "cmd": ["claude", "-p", "--output-format", "text"],
    "model_flag": "--model",
    "base_url": "",
    "default_model": "",  # empty => the CLI's own default model
    "models": ["", "sonnet", "opus", "haiku"],
    "needs_key": False,
    "key_env": None,
    "timeout": 300.0,
    "max_tokens": 0,
}

PROVIDERS["codex"] = {
    "label": "Codex CLI (local)",
    "transport": "cli",
    # exec = non-interactive; read-only sandbox so a reasoning call can't touch
    # the machine. Adjust via RECONMASTER_CODEX_CMD if your version differs.
    "cmd": ["codex", "exec", "--sandbox", "read-only"],
    "model_flag": "--model",
    "base_url": "",
    "default_model": "",
    "models": ["", "gpt-5-codex", "o4-mini"],
    "needs_key": False,
    "key_env": None,
    "timeout": 300.0,
    "max_tokens": 0,
}

PROVIDERS["opencode"] = {
    "label": "OpenCode (local CLI)",
    "transport": "cli",
    "cmd": ["opencode", "run", "{prompt}"],
    "model_flag": "--model",
    "base_url": "",
    "default_model": "",
    "models": [""],
    "needs_key": False,
    "key_env": None,
    "timeout": 300.0,
    "max_tokens": 0,
}

# Kept for backwards compatibility with earlier callers.
DEFAULT_MODEL = PROVIDERS[DEFAULT_PROVIDER]["default_model"]

# Reasoning-engine guard prepended to every CLI-agent prompt: these agents can
# run commands and edit files, but here they must only reason and reply.
_CLI_BRAIN_GUARD = (
    "[You are being used as a pure reasoning engine. Do NOT run commands, call "
    "tools, browse, or edit files — take no action of any kind. Read the request "
    "below and reply with ONLY the requested answer text.]\n\n"
)

# Kept deliberately compact — every word here is input tokens on every call.
SYSTEM_PROMPT = """You are a blackhat-minded offensive-security analyst on a bug-bounty \
engagement. You get structured recon data (JSON) for one target. Hunt real, \
exploitable bugs and exploit chains — logic flaws, auth/OTP bypasses, IDOR/BOLA, \
mass assignment, business-logic abuse, injection, exposed secrets, known CVEs and \
zero-day candidate behavior. Be specific, technical, no padding; reason ONLY from \
the data (never invent findings or claim a CVE without an observed version).

Return GitHub-flavoured Markdown with these sections; omit any with nothing to report:
## Attack Surface Summary — 2-3 sentences: what/where the target is, its exposure and likely exploit paths.
## Key Observations — ranked bullets of the most security-relevant findings (exposed services, missing controls, auth/OTP/logic weaknesses, interesting subs/ports, tech versions, TLS, email spoofing); say why each matters and what it enables.
## Exploit Chains & Zero-Day Hypotheses — concrete multi-step attack paths and logic-bug hypotheses worth testing next, ranked by impact.
## CVE Candidates — version-aware CVE matches with evidence, plus suspicious component/version combinations to validate.
## Recommended Next Steps — numbered, prioritised, concrete actions, each naming the tool/technique and tied to a finding (e.g. account_signup, otp_bypass, bizlogic, authz_idor, injection_probe, cve_correlate).
## Highest-Value Google Dorks — the 5 catalogue dorks most worth running first and what each surfaces.
## Caveats — one short bullet list of what wasn't covered.

Be aggressive and adversarial in your hypotheses, but never invent evidence. \
Keep it tight — under ~450 words total."""


def provider_meta() -> dict:
    """Front-end-friendly view of the provider registry (no secrets)."""
    return {
        name: {
            "label": p["label"],
            "default_model": p["default_model"],
            "models": p.get("models", []),
            "base_url": p["base_url"],
            "needs_key": p["needs_key"],
            "key_env": p["key_env"],
            "transport": p.get("transport", "http"),
        }
        for name, p in PROVIDERS.items()
    }


def _cli_command(provider: str, cfg: dict, model: str) -> list[str]:
    """Build the argv for a CLI-agent provider, honoring an env override and
    injecting the chosen model. The literal "{model}" is substituted inline; a
    ``model_flag`` is appended as ``[flag, model]`` when a model is set."""
    override = os.environ.get(f"RECONMASTER_{(provider or '').upper()}_CMD")
    argv = shlex.split(override) if override else list(cfg.get("cmd") or [])
    model = (model or cfg.get("default_model") or "").strip()
    argv = [a.replace("{model}", model) for a in argv]
    flag = cfg.get("model_flag")
    if model and flag and flag not in argv and "{model}" not in "".join(cfg.get("cmd") or []):
        argv += [flag, model]
    return argv


def _cli_agent(provider: str, cfg: dict, system: str, user: str, *,
               model: str | None, timeout: float | None) -> dict:
    """Run a local coding-agent CLI as a one-shot brain. Returns
    {'content', 'usage', 'error'}. The prompt is piped on stdin unless the argv
    carries the literal "{prompt}" (then it is passed as that argument). Never
    uses a shell; never needs an API key."""
    label = cfg.get("label", provider)
    out = {"content": "", "usage": None, "error": None}
    argv = _cli_command(provider, cfg, model or "")
    if not argv:
        out["error"] = f"No CLI command configured for {label}."
        return out
    if shutil.which(argv[0]) is None:
        out["error"] = (f"{label}: CLI '{argv[0]}' not found on PATH. Install it, or set "
                        f"RECONMASTER_{(provider or '').upper()}_CMD to the right command.")
        return out

    prompt = _CLI_BRAIN_GUARD + (f"{system}\n\n{user}" if system else user)
    use_stdin = "{prompt}" not in argv
    final_argv = [(prompt if a == "{prompt}" else a) for a in argv]
    try:
        proc = subprocess.run(
            final_argv, input=(prompt if use_stdin else None),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout or cfg.get("timeout", 300.0), shell=False,
        )
    except subprocess.TimeoutExpired:
        out["error"] = f"{label}: CLI timed out after {int(timeout or cfg.get('timeout', 300.0))}s."
        return out
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{label}: CLI failed to run: {exc}"
        return out

    if proc.returncode != 0:
        tail = ((proc.stderr or proc.stdout or "").strip())[-400:]
        out["error"] = f"{label}: CLI exited {proc.returncode}. {tail}".strip()
        return out
    content = _strip_reasoning((proc.stdout or "").strip())
    if not content:
        tail = ((proc.stderr or "").strip())[-200:]
        out["error"] = f"{label}: CLI returned no output. {tail}".strip()
        return out
    out["content"] = content
    return out


def _prune(obj):
    """Drop null / empty values recursively — cuts input tokens with no info loss."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            v = _prune(v)
            if v not in (None, "", [], {}):
                out[k] = v
        return out
    if isinstance(obj, list):
        return [_prune(v) for v in obj if _prune(v) not in (None, "", [], {})]
    return obj


def _compact_findings(results: dict) -> dict:
    """Trim the full result blob down to what the model needs (and fits).

    Aggressively capped and pruned so the request stays token-cheap — output is
    where most of the cost is, but a lean prompt helps too (esp. cache misses).
    """
    http = []
    for h in results.get("http", []):
        http.append({
            "url": h.get("url"),
            "status": h.get("status"),
            "final_url": h.get("final_url") if h.get("final_url") != h.get("url") else None,
            "server": h.get("server"),
            "title": (h.get("title") or "")[:80] or None,
            "technologies": h.get("technologies"),
            "missing_security_headers": h.get("security_headers", {}).get("missing"),
            "cookie_issues": h.get("set_cookie_flags"),
            "cors": h.get("interesting_headers", {}).get("access-control-allow-origin"),
            "error": h.get("error"),
        })
    ports = {ip: [f"{p['port']}/{p['service']}" for p in plist]
             for ip, plist in results.get("ports", {}).items()}
    subs = results.get("subdomains", {}).get("subdomains", [])

    ui = results.get("url_intel") or {}
    url_intel = {
        "total": ui.get("total"),
        "alive": ui.get("alive_count"),
        "bucket_counts": ui.get("category_counts"),
        "admin_login_sample": (ui.get("admin_login") or [])[:8],
        "js_file_count": len(ui.get("js_files") or []),
    } if ui else None

    ja = results.get("jsanalyze") or {}
    js_findings = {
        "files_scanned": ja.get("files_scanned"),
        "secrets": [{"type": s.get("type"), "url": s.get("url"),
                     "confidence": s.get("confidence"), "preview": _redact(s.get("match", ""))}
                    for s in (ja.get("secrets") or [])[:12]],
        "endpoints_sample": (ja.get("endpoints") or [])[:15],
    } if ja else None

    oob = results.get("oob") or {}
    oob_findings = {
        "probes_sent": oob.get("probes_sent"),
        "interactions": oob.get("interactions"),
    } if oob else None

    dalfox = ((results.get("tools") or {}).get("dalfox")) or None
    return _prune({
        "target": results.get("target"),
        "kind": results.get("kind"),
        "registered_domain": results.get("registered_domain"),
        "resolved_ips": results.get("resolution", {}).get("ips"),
        "asn_geo": results.get("asn_geo"),
        "whois": results.get("whois", {}).get("data"),
        "dns_records": results.get("dns", {}).get("records"),
        "email_security": results.get("dns", {}).get("email_security"),
        "subdomains_count": len(subs),
        "subdomains_sample": subs[:20],
        "open_ports": ports,
        "http": http,
        "tls": results.get("tls"),
        "robots_disallowed": results.get("robots", {}).get("disallowed"),
        "search_result_count": results.get("search", {}).get("total_results"),
        "url_intel": url_intel,
        "js_findings": js_findings,
        "oob_interactions": oob_findings,
        "dalfox_xss": dalfox,
        "dork_categories": [d["category"] for d in results.get("dorks", [])],
        "dork_samples": [
            f"{row['label']}: {row['query']}"
            for cat in results.get("dorks", [])
            for row in cat["dorks"]
        ][:12],
    })


def _redact(s: str) -> str:
    """Mask a discovered secret so the analyst can prioritise without echoing it."""
    s = str(s or "")
    if len(s) <= 10:
        return s[:2] + "…"
    return f"{s[:4]}…{s[-4:]} ({len(s)} chars)"


redact_secret = _redact


# DeepSeek list prices, USD per 1M tokens (standard rate). These are published
# rates and can change / have off-peak discounts — shown as an ESTIMATE only.
# flash/v4-pro are priced here at the chat/reasoner tiers as a stand-in until the
# exact V4.1 figures are confirmed; verify: https://api-docs.deepseek.com (pricing)
DEEPSEEK_PRICING = {
    "deepseek-flash":    {"cache_hit": 0.07, "cache_miss": 0.27, "output": 1.10},
    "deepseek-v4-pro":   {"cache_hit": 0.14, "cache_miss": 0.55, "output": 2.19},
    "deepseek-chat":     {"cache_hit": 0.07, "cache_miss": 0.27, "output": 1.10},
    "deepseek-reasoner": {"cache_hit": 0.14, "cache_miss": 0.55, "output": 2.19},
}


def _deepseek_cost(model: str, usage: dict) -> float | None:
    """Estimate USD cost for a DeepSeek call from its token usage."""
    rate = DEEPSEEK_PRICING.get(model) or DEEPSEEK_PRICING["deepseek-chat"]
    out_tok = usage.get("completion_tokens") or 0
    hit = usage.get("prompt_cache_hit_tokens")
    miss = usage.get("prompt_cache_miss_tokens")
    if hit is None and miss is None:
        # no cache breakdown — price all input at the (higher) cache-miss rate
        miss = usage.get("prompt_tokens") or 0
        hit = 0
    hit, miss = hit or 0, miss or 0
    cost = (hit * rate["cache_hit"] + miss * rate["cache_miss"]
            + out_tok * rate["output"]) / 1_000_000
    return round(cost, 6)


def _extra_headers(provider: str, base_url: str | None) -> dict:
    """Provider-specific, non-sensitive request headers.

    OpenRouter accepts optional attribution headers (app title / referer) used
    only for its public leaderboards. They carry the project's public identity —
    never any user, machine, or account data.
    """
    base = base_url or ""
    if provider == "openrouter" or "openrouter.ai" in base:
        return {"X-Title": "ReconMaster",
                "HTTP-Referer": "https://github.com/0xsh4n/reconmaster"}
    return {}


def _usage_summary(provider: str, model: str, raw: dict | None) -> dict | None:
    """Normalise a provider's token usage into one shape, with DeepSeek cost."""
    if not raw:
        return None
    pt = raw.get("prompt_tokens")
    if pt is None:
        pt = raw.get("prompt_eval_count")  # Ollama native
    ct = raw.get("completion_tokens")
    if ct is None:
        ct = raw.get("eval_count")  # Ollama native
    pt, ct = pt or 0, ct or 0
    tt = raw.get("total_tokens") or (pt + ct)
    out = {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": tt}
    for k in ("prompt_cache_hit_tokens", "prompt_cache_miss_tokens"):
        if raw.get(k) is not None:
            out[k] = raw[k]
    # OpenRouter (and some OpenAI-compatible gateways) return the EXACT USD charge
    # for the call in usage.cost — prefer it over any list-price estimate.
    if raw.get("cost") is not None:
        try:
            out["estimated_cost_usd"] = round(float(raw["cost"]), 6)
            out["cost_exact"] = True
            label = PROVIDERS.get(provider, {}).get("label", provider or "provider")
            out["cost_note"] = f"billed by {label} (exact)"
        except (TypeError, ValueError):
            pass
    elif provider == "deepseek":
        out["estimated_cost_usd"] = _deepseek_cost(model, out)
        out["cost_note"] = "estimate at DeepSeek list price — verify current rates / your dashboard"
    elif provider == "ollama":
        out["estimated_cost_usd"] = 0.0
        out["cost_note"] = "local model — free"
    return out


def _strip_reasoning(text: str) -> str:
    """Remove <think>…</think> blocks emitted by reasoning models (qwen3, R1)."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    return text.strip()


def _extract_json(text: str):
    """Best-effort: parse a JSON array/object out of a model reply (handles code
    fences and leading prose). Returns the parsed value or None."""
    if not text:
        return None
    text = text.strip()
    # strip ```json … ``` fences
    fence = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL | re.IGNORECASE)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except Exception:
        pass
    # fall back to the first balanced [...] or {...}
    for opener, closer in (("[", "]"), ("{", "}")):
        i, j = text.find(opener), text.rfind(closer)
        if 0 <= i < j:
            try:
                return json.loads(text[i:j + 1])
            except Exception:
                continue
    return None


def _ollama_native(model, base, system, user, num_predict, timeout, result):
    """Call Ollama's native /api/chat with thinking disabled.

    qwen3 ignores /no_think over the OpenAI-compat endpoint and spends the whole
    token budget "thinking" (empty content). The native API's ``think: false``
    turns reasoning off so the model writes the answer directly — much faster on
    CPU and it actually returns content.
    """
    root = base.split("/v1")[0].rstrip("/") if "/v1" in base else base.rstrip("/")
    url = root + "/api/chat"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "think": False,  # ignored by non-thinking models (e.g. qwen2.5) — harmless
        "keep_alive": "30m",  # keep the model resident so later scans skip the load
        "options": {"temperature": 0.3, "num_predict": num_predict},
    }
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
    except requests.exceptions.ConnectionError as exc:
        result["error"] = (
            f"Could not reach Ollama at {root}. Start it with `ollama serve` "
            f"and pull the model: `ollama pull {model}`. ({exc})"
        )
        return result
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Request to Ollama failed: {exc}"
        return result

    if resp.status_code == 404:
        result["error"] = f"Ollama: model '{model}' not found. Pull it with `ollama pull {model}`."
        return result
    if resp.status_code != 200:
        result["error"] = f"Ollama HTTP {resp.status_code}: {resp.text[:300]}"
        return result
    try:
        data = resp.json()
        content = (data.get("message", {}) or {}).get("content", "")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Unexpected Ollama response: {exc}"
        return result

    content = _strip_reasoning(content).strip()
    if not content:
        result["error"] = (
            "Ollama returned an empty answer (the model may have hit the token "
            "cap while reasoning). Try a non-thinking model like "
            "'qwen2.5:7b-instruct' or a smaller one like 'qwen3:1.7b'."
        )
        return result
    result["markdown"] = content
    result["usage"] = _usage_summary("ollama", model, data)
    return result


def analyze(
    results: dict,
    api_key: str | None = None,
    model: str | None = None,
    provider: str = DEFAULT_PROVIDER,
    base_url: str | None = None,
    verify_tls: bool = True,
    timeout: float | None = None,
) -> dict:
    """Call the chosen provider and return {'markdown', 'provider', 'model', 'error'}."""
    cfg = PROVIDERS.get(provider) or PROVIDERS[DEFAULT_PROVIDER]
    label = cfg["label"]
    model = (model or cfg["default_model"]).strip()
    base = (base_url or cfg["base_url"]).rstrip("/")
    url = base + "/chat/completions"
    timeout = timeout or cfg["timeout"]

    result = {"markdown": "", "error": None, "provider": provider, "model": model}

    if cfg["needs_key"] and not api_key:
        result["error"] = f"No {label} API key provided."
        return result

    # Compact JSON (no indentation/whitespace) to minimise input tokens.
    user_content = (
        "Recon data (JSON). Analyse per your instructions; be concise.\n```json\n"
        + json.dumps(_compact_findings(results), separators=(",", ":"), default=str)
        + "\n```"
    )
    if provider == "ollama":
        # Local models are often CPU-only and slow — ask for a tight answer so
        # generation stays well under the timeout.
        user_content += (
            "\n\nIMPORTANT (slow local model): Begin your reply immediately with "
            "the line '## Attack Surface Summary' — do NOT restate, quote or "
            "summarise the input first, and write no preamble. Keep the whole "
            "response under ~250 words with terse bullets, and omit any section "
            "that has nothing to report."
        )
        # Use Ollama's native API so we can hard-disable qwen3 "thinking"
        # (the OpenAI /v1 layer ignores /no_think and burns the whole token
        # budget on a <reasoning> field, returning empty content).
        return _ollama_native(model, base, SYSTEM_PROMPT, user_content,
                              cfg.get("max_tokens", 700), timeout, result)

    if cfg.get("transport") == "cli":
        r = _cli_agent(provider, cfg, SYSTEM_PROMPT, user_content,
                       model=model, timeout=timeout)
        result["markdown"] = _strip_reasoning(r.get("content", "") or "")
        result["error"] = r.get("error")
        result["usage"] = r.get("usage")
        return result

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
        "temperature": 0.3,
        "max_tokens": cfg.get("max_tokens", 3000),
        "stream": False,
    }
    if provider == "deepseek" and "reasoner" not in model.lower():
        # DeepSeek V4.x models default to THINKING mode ON, which adds latency and
        # bills reasoning tokens. Recon wants a tight, cheap answer, so turn it off.
        # (deepseek-reasoner is a dedicated thinking model — leave that one alone.)
        payload["thinking"] = {"type": "disabled"}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    headers.update(_extra_headers(provider, base))

    try:
        resp = requests.post(url, headers=headers, json=payload,
                             timeout=timeout, verify=verify_tls)
    except requests.exceptions.SSLError as exc:
        result["error"] = (
            f"TLS verification failed talking to {label}: {exc}. "
            "Your machine likely intercepts HTTPS (AV/proxy). Tick "
            "'Allow insecure TLS for AI calls', or install the 'truststore' "
            "package so Python trusts the Windows cert store."
        )
        return result
    except requests.exceptions.ConnectionError as exc:
        if provider == "ollama":
            result["error"] = (
                f"Could not reach Ollama at {base}. Start it with `ollama serve` "
                f"and pull the model: `ollama pull {model}`. ({exc})"
            )
        else:
            result["error"] = f"Could not connect to {label}: {exc}"
        return result
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Request to {label} failed: {exc}"
        return result

    if resp.status_code == 401:
        result["error"] = f"{label} rejected the API key (401)."
        return result
    if resp.status_code == 402:
        result["error"] = f"{label} account has insufficient balance (402)."
        return result
    if resp.status_code == 404:
        if provider == "ollama":
            hint = f"Pull it with `ollama pull {model}`."
        else:
            known = ", ".join(cfg.get("models", []))
            hint = (f"Valid {label} models: {known}."
                    if known else "Pick a valid model ID from the provider's catalogue.")
            if provider == "deepseek":
                hint += (" If a model you expect is missing, your API key's account "
                         "may not have it enabled yet.")
        result["error"] = f"{label} returned 404 — model '{model}' not found. {hint}"
        return result
    if resp.status_code == 429:
        result["error"] = f"{label} rate/quota limit hit (429). Try again shortly."
        return result
    if resp.status_code != 200:
        result["error"] = f"{label} HTTP {resp.status_code}: {resp.text[:300]}"
        return result

    try:
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        result["usage"] = _usage_summary(provider, model, data.get("usage"))
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Unexpected {label} response: {exc}"
        return result

    result["markdown"] = _strip_reasoning(content)
    return result


def _chat(system: str, user: str, *, provider: str, model: str | None,
          api_key: str | None, base_url: str | None, verify_tls: bool,
          timeout: float | None, max_tokens: int) -> dict:
    """Minimal one-shot chat used by structured helpers (e.g. secret triage).

    Returns {'content', 'usage', 'error'}. Shares the provider quirks of
    analyze() (Ollama native path, DeepSeek thinking-off) but hands back the raw
    text instead of formatting Markdown, so callers can parse JSON from it.
    """
    cfg = PROVIDERS.get(provider) or PROVIDERS[DEFAULT_PROVIDER]
    label = cfg["label"]
    model = (model or cfg["default_model"]).strip()
    base = (base_url or cfg["base_url"]).rstrip("/")
    timeout = timeout or cfg["timeout"]
    out = {"content": "", "usage": None, "error": None}

    if cfg["needs_key"] and not api_key:
        out["error"] = f"No {label} API key provided."
        return out

    if provider == "ollama":
        r = {"markdown": "", "error": None, "usage": None}
        _ollama_native(model, base, system, user, max_tokens, timeout, r)
        out["content"], out["usage"], out["error"] = (
            r.get("markdown", ""), r.get("usage"), r.get("error"))
        return out

    if cfg.get("transport") == "cli":
        return _cli_agent(provider, cfg, system, user, model=model, timeout=timeout)

    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "temperature": 0.1,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if provider == "deepseek" and "reasoner" not in model.lower():
        payload["thinking"] = {"type": "disabled"}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    headers.update(_extra_headers(provider, base))
    try:
        resp = requests.post(base + "/chat/completions", headers=headers,
                             json=payload, timeout=timeout, verify=verify_tls)
    except requests.exceptions.SSLError as exc:
        out["error"] = f"TLS verification failed talking to {label}: {exc}"
        return out
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"Request to {label} failed: {exc}"
        return out
    if resp.status_code != 200:
        out["error"] = f"{label} HTTP {resp.status_code}: {resp.text[:200]}"
        return out
    try:
        data = resp.json()
        out["content"] = _strip_reasoning(data["choices"][0]["message"]["content"])
        out["usage"] = _usage_summary(provider, model, data.get("usage"))
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"Unexpected {label} response: {exc}"
    return out


TRIAGE_SYSTEM = """You are a security analyst triaging secrets that a scanner \
found in a website's client-side JavaScript on an AUTHORIZED engagement. Each \
item gives a secret TYPE, the URL, a confidence, a baseline severity, and a \
REDACTED preview (the real value is withheld on purpose — judge by type and \
context, do not ask for it). For each item decide:
- severity: one of critical, high, medium, low, info
- low_hanging_fruit: true if it is a live, directly-usable credential exposed \
client-side that an attacker could abuse with little effort
- note: <= 15 words on impact or why it matters

Rules: a real provider/cloud secret key or private key exposed in client JS is \
typically critical/high; short-lived or public-by-design tokens are lower; a \
generic/low-confidence assignment is usually low unless the context says more. \
Return ONLY a compact JSON array, one object per item, with keys \
i, severity, low_hanging_fruit, note. No prose, no code fence."""


def triage_js_secrets(
    secrets: list[dict],
    api_key: str | None = None,
    model: str | None = None,
    provider: str = DEFAULT_PROVIDER,
    base_url: str | None = None,
    verify_tls: bool = True,
    timeout: float | None = None,
    max_items: int = 30,
) -> dict:
    """AI-refine severities for JS secret findings and flag low-hanging fruit.

    Only REDACTED previews leave the machine (never the secret value). Returns
    {'triaged': [...secrets with severity/lhf/ai_note...], 'usage', 'error'}.
    On any error it returns the secrets unchanged (baseline severity preserved).
    """
    result = {"triaged": list(secrets or []), "error": None, "usage": None,
              "provider": provider, "model": model or ""}
    secrets = list(secrets or [])
    if not secrets:
        return result

    sample = secrets[:max_items]
    items = [{
        "i": i,
        "type": s.get("type"),
        "url": s.get("url"),
        "confidence": s.get("confidence"),
        "baseline_severity": s.get("severity"),
        "preview": _redact(s.get("match", "")),
    } for i, s in enumerate(sample)]
    user = ("Triage these JS secrets (previews are REDACTED on purpose):\n"
            + json.dumps(items, separators=(",", ":")))

    chat = _chat(TRIAGE_SYSTEM, user, provider=provider, model=model,
                 api_key=api_key, base_url=base_url, verify_tls=verify_tls,
                 timeout=timeout, max_tokens=900)
    result["usage"] = chat["usage"]
    if chat["error"]:
        result["error"] = chat["error"]
        return result

    parsed = _extract_json(chat["content"])
    if isinstance(parsed, dict):
        parsed = parsed.get("findings") or parsed.get("items") or []
    if not isinstance(parsed, list):
        result["error"] = "AI triage returned unparseable output; kept baseline severities."
        return result

    by_i = {}
    for row in parsed:
        if isinstance(row, dict) and row.get("i") is not None:
            try:
                by_i[int(row["i"])] = row
            except (TypeError, ValueError):
                pass

    triaged = []
    for i, s in enumerate(sample):
        row = by_i.get(i, {})
        sev = str(row.get("severity", "")).lower().strip()
        if sev not in SEVERITY_RANK:
            sev = s.get("severity", "medium")
        triaged.append({**s, "severity": sev,
                        "lhf": bool(row.get("low_hanging_fruit")),
                        "ai_note": str(row.get("note", ""))[:200]})
    triaged.extend(secrets[len(sample):])  # anything past the cap, unchanged
    result["triaged"] = triaged
    return result



extract_json = _extract_json


def _resolve_provider_cfg(provider: str, base_url: str | None) -> dict:
    """Return provider config, supporting custom OpenAI-compatible endpoints."""
    if provider in PROVIDERS:
        return PROVIDERS[provider]
    if base_url:
        return {
            "label": provider or "OpenAI-compatible",
            "base_url": base_url,
            "default_model": "gpt-4o-mini",
            "models": [],
            "needs_key": False,
            "key_env": None,
            "timeout": 120.0,
            "max_tokens": 1100,
        }
    return PROVIDERS[DEFAULT_PROVIDER]


def resolve_role_config(
    role: str,
    *,
    default_provider: str = DEFAULT_PROVIDER,
    default_model: str | None = None,
    default_key: str | None = None,
    default_base_url: str | None = None,
    role_configs: dict | None = None,
) -> dict:
    """Resolve provider/model/key/base_url for a specific agent role.

    Roles: 'planner', 'analysis', 'classifier'. Falls back to the primary
    configured provider/model when a role override is empty.
    """
    ov = (role_configs or {}).get(role) or {}
    provider = (ov.get("provider") or default_provider or DEFAULT_PROVIDER).strip()
    cfg = _resolve_provider_cfg(provider, ov.get("base_url") or default_base_url)
    model = (ov.get("model") or default_model or cfg["default_model"]).strip()
    key = ov.get("api_key") if ov.get("api_key") is not None else default_key
    base_url = (ov.get("base_url") or default_base_url or cfg["base_url"] or "").strip() or None
    return {
        "role": role,
        "provider": provider,
        "model": model,
        "api_key": key,
        "base_url": base_url,
        "needs_key": bool(cfg.get("needs_key", True)),
    }


def _is_retryable_error(err: str | None) -> bool:
    """True when a provider error is transient and worth a failover attempt.

    Config/auth errors (400/401/402/403/404, bad key, insufficient balance) are
    the operator's to fix and must NOT be masked by silently using another
    provider — those return False. Rate limits, 5xx, timeouts and connection
    failures are transient and return True.
    """
    e = (err or "").lower()
    codes = set(re.findall(r"\b([45]\d\d)\b", e))
    # Config/auth problems are the operator's to fix — never mask them via failover.
    if codes & {"400", "401", "402", "403", "404", "405", "409", "422"}:
        return False
    if "rejected the api key" in e or "insufficient balance" in e:
        return False
    # Transient: rate limits, 5xx, timeouts, connection/TLS failures.
    if codes & {"408", "425", "429", "500", "502", "503", "504", "520", "522", "524"}:
        return True
    return any(x in e for x in ("timeout", "timed out", "could not connect",
                                "connection", "failed talking", "temporarily",
                                "unavailable", "request to"))


def _structured_once(system: str, user_str: str, *, provider: str, model: str,
                     api_key: str | None, base_url: str | None, verify_tls: bool,
                     timeout: float | None, max_tokens: int) -> dict:
    """One provider attempt for structured_chat. Returns {'content','usage','error'}."""
    cfg = _resolve_provider_cfg(provider, base_url)
    if cfg.get("needs_key") and not api_key:
        return {"content": "", "usage": None,
                "error": f"No {cfg.get('label', provider)} API key provided."}
    if cfg.get("transport") == "cli":
        return _chat(system, user_str, provider=provider, model=model,
                     api_key=api_key, base_url=None, verify_tls=verify_tls,
                     timeout=timeout or cfg.get("timeout", 300.0), max_tokens=max_tokens)
    base = (base_url or cfg["base_url"]).rstrip("/")
    if not base:
        return {"content": "", "usage": None,
                "error": f"No endpoint base URL configured for {provider}."}
    if provider in PROVIDERS:
        return _chat(system, user_str, provider=provider, model=model,
                     api_key=api_key, base_url=base, verify_tls=verify_tls,
                     timeout=timeout or cfg.get("timeout", 60.0), max_tokens=max_tokens)
    # Custom OpenAI-compatible endpoint (no registry entry).
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    headers.update(_extra_headers(provider, base))
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user_str}],
        "temperature": 0.1,
        "max_tokens": max_tokens,
        "stream": False,
    }
    chat = {"content": "", "usage": None, "error": None}
    try:
        resp = requests.post(base + "/chat/completions", headers=headers,
                             json=payload, timeout=timeout or 60.0, verify=verify_tls)
        if resp.status_code != 200:
            chat["error"] = f"{provider} HTTP {resp.status_code}: {resp.text[:200]}"
        else:
            data = resp.json()
            chat["content"] = _strip_reasoning(data["choices"][0]["message"]["content"])
            chat["usage"] = _usage_summary(provider, model, data.get("usage"))
    except Exception as exc:  # noqa: BLE001
        chat["error"] = f"Request to {provider} failed: {exc}"
    return chat


def structured_chat(
    system: str,
    user_payload: dict | str,
    *,
    role: str = "analysis",
    provider: str = DEFAULT_PROVIDER,
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    verify_tls: bool = True,
    timeout: float | None = None,
    max_tokens: int = 900,
    required_keys: tuple[str, ...] = (),
    fallbacks: list[dict] | None = None,
) -> dict:
    """Execute a modular structured-JSON AI call for the autonomous agent.

    Returns {'data': dict|list|None, 'raw': str, 'usage': dict|None,
             'error': str|None, 'provider': str, 'model': str,
             'role': str, 'prompt_version': str}.
    """
    cfg = _resolve_provider_cfg(provider, base_url)
    resolved_model = (model or cfg["default_model"]).strip()
    resolved_base = (base_url or cfg["base_url"]).rstrip("/")
    out = {
        "data": None,
        "raw": "",
        "usage": None,
        "error": None,
        "provider": provider,
        "model": resolved_model,
        "role": role,
        "prompt_version": PROMPT_VERSION,
    }
    if cfg.get("needs_key") and not api_key:
        out["error"] = f"No {cfg.get('label', provider)} API key provided."
        return out
    if not resolved_base and cfg.get("transport") != "cli":
        out["error"] = f"No endpoint base URL configured for {provider}."
        return out

    if isinstance(user_payload, (dict, list)):
        user_str = json.dumps(_prune(user_payload), separators=(",", ":"), default=str)
    else:
        user_str = str(user_payload or "")

    # Primary attempt, then the optional failover chain. Each fallback inherits
    # any field it omits from the primary. We advance to the next provider only on
    # a transient error (429/5xx/network/TLS) or a fallback that is not configured;
    # a primary config error (401/402/404) is surfaced as-is, never masked.
    attempts = [{"provider": provider, "model": resolved_model,
                 "api_key": api_key, "base_url": resolved_base}]
    for fb in (fallbacks or []):
        if not isinstance(fb, dict):
            continue
        fb_provider = (fb.get("provider") or provider).strip()
        fb_cfg = _resolve_provider_cfg(fb_provider, fb.get("base_url") or base_url)
        attempts.append({
            "provider": fb_provider,
            "model": (fb.get("model") or fb_cfg["default_model"]).strip(),
            "api_key": fb.get("api_key") if fb.get("api_key") is not None else api_key,
            "base_url": (fb.get("base_url") or fb_cfg["base_url"] or "").rstrip("/"),
        })

    chat = {"content": "", "usage": None, "error": "no AI attempt made"}
    for idx, att in enumerate(attempts):
        chat = _structured_once(
            system, user_str, provider=att["provider"], model=att["model"],
            api_key=att["api_key"], base_url=att["base_url"],
            verify_tls=verify_tls, timeout=timeout, max_tokens=max_tokens)
        err = chat.get("error")
        if not err:
            if idx > 0:  # a fallback served the request
                out["provider"] = att["provider"]
                out["model"] = att["model"]
                out["failover"] = {"from": attempts[0]["provider"],
                                   "to": att["provider"], "after_attempts": idx}
            break
        if idx == len(attempts) - 1:
            break  # last candidate — surface its error
        missing_cfg = ("api key provided" in err.lower()
                       or "base url configured" in err.lower())
        if not (missing_cfg or _is_retryable_error(err)):
            break  # hard config error on this candidate — do not mask it

    out["raw"] = chat.get("content", "")
    out["usage"] = chat.get("usage")
    if chat.get("error"):
        out["error"] = chat["error"]
        return out

    parsed = _extract_json(out["raw"])
    if parsed is None:
        out["error"] = "AI returned non-JSON output."
        return out
    if required_keys and isinstance(parsed, dict):
        missing = [k for k in required_keys if k not in parsed]
        if missing:
            out["error"] = f"AI JSON missing required keys: {', '.join(missing)}"
            return out
    out["data"] = parsed
    return out
