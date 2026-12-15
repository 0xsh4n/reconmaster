"""Application settings + external-integration credentials (PROMPT 02).

App settings are small JSON-encoded key/value pairs. Integration credentials
(API keys / secrets) are stored **encrypted** via [[secretbox]] and are never
returned to the frontend in the clear — only a masked hint. ``get_key`` /
``get_secret`` decrypt for backend use (scan + connection test) only.
"""

from __future__ import annotations

import json
from datetime import datetime

import requests

from . import secretbox, store
from .utils import DEFAULT_UA

# name -> display + test metadata. ``secret`` = needs an API secret as well as a key.
INTEGRATIONS = {
    "deepseek": {"label": "DeepSeek", "kind": "ai", "secret": False, "base": "https://api.deepseek.com"},
    "openai": {"label": "OpenAI-compatible", "kind": "ai", "secret": False, "base": "https://api.openai.com/v1"},
    "sandbase": {"label": "Sandbase", "kind": "ai", "secret": False, "base": ""},
    "openrouter": {"label": "OpenRouter", "kind": "ai", "secret": False, "base": "https://openrouter.ai/api/v1"},
    "ollama": {"label": "Ollama (local)", "kind": "ai", "secret": False, "base": "http://localhost:11434"},
    "shodan": {"label": "Shodan", "kind": "intel", "secret": False, "base": "https://api.shodan.io"},
    "censys": {"label": "Censys", "kind": "intel", "secret": True, "base": "https://search.censys.io"},
    "hackerone": {"label": "HackerOne Scope API", "kind": "scope", "secret": True, "key_label": "API username", "secret_label": "API token", "base": "https://api.hackerone.com"},
    "bugcrowd": {"label": "Bugcrowd Scope API (US)", "kind": "scope", "secret": False, "key_label": "Authorization token (Token id:secret)", "base": "https://hacker-api.bugcrowd.com"},
    "bugcrowd_eu": {"label": "Bugcrowd Scope API (EU)", "kind": "scope", "secret": False, "key_label": "Authorization token (Token id:secret)", "base": "https://hacker-api.eu.bugcrowd.net"},
}

# App-setting defaults (frontend merges these; backend reads via get_setting).
DEFAULTS = {
    "theme": "backtrack",
    "accent": "",
    "default_workflow": "full",
    "default_rate": 2,
    "default_timeout": 8,
    "ai_enabled": True,
    "default_provider": "deepseek",
    "default_model": "",
    "planner_provider": "",
    "planner_model": "",
    "analysis_provider": "",
    "analysis_model": "",
    "classifier_provider": "",
    "classifier_model": "",
    "autonomous_approval_required": True,
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    with store.LOCK, store.connect() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key   TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS integrations (
                name        TEXT PRIMARY KEY,
                enabled     INTEGER NOT NULL DEFAULT 1,
                key_enc     TEXT,
                secret_enc  TEXT,
                base_url    TEXT,
                last_test   TEXT,
                last_status TEXT,
                updated     TEXT
            );
            """
        )


# ------------------------------------------------------------- app settings
def get_setting(key: str, default=None):
    with store.LOCK, store.connect() as c:
        row = c.execute("SELECT value FROM app_settings WHERE key=?", (key,)).fetchone()
    if not row:
        return default if default is not None else DEFAULTS.get(key)
    try:
        return json.loads(row["value"])
    except Exception:
        return row["value"]


def get_all_settings() -> dict:
    out = dict(DEFAULTS)
    with store.LOCK, store.connect() as c:
        for r in c.execute("SELECT key,value FROM app_settings").fetchall():
            try:
                out[r["key"]] = json.loads(r["value"])
            except Exception:
                out[r["key"]] = r["value"]
    return out


def set_setting(key: str, value):
    with store.LOCK, store.connect() as c:
        c.execute("INSERT INTO app_settings(key,value) VALUES(?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, json.dumps(value)))


def set_settings(d: dict):
    for k, v in (d or {}).items():
        if isinstance(k, str) and k in DEFAULTS:
            set_setting(k, v)


# ------------------------------------------------------------- integrations
def _row(name: str):
    with store.LOCK, store.connect() as c:
        return c.execute("SELECT * FROM integrations WHERE name=?", (name,)).fetchone()


def list_integrations() -> list[dict]:
    """Masked view for the frontend — never the raw key/secret."""
    rows = {}
    with store.LOCK, store.connect() as c:
        for r in c.execute("SELECT * FROM integrations").fetchall():
            rows[r["name"]] = r
    out = []
    for name, meta in INTEGRATIONS.items():
        r = rows.get(name)
        key_plain = secretbox.decrypt(r["key_enc"]) if r and r["key_enc"] else ""
        sec_plain = secretbox.decrypt(r["secret_enc"]) if r and r["secret_enc"] else ""
        out.append({
            "name": name, "label": meta["label"], "kind": meta["kind"],
            "needs_secret": meta["secret"],
            "key_label": meta.get("key_label", "API key"),
            "secret_label": meta.get("secret_label", "API secret"),
            "enabled": bool(r["enabled"]) if r else False,
            "has_key": bool(key_plain),
            "key_hint": secretbox.mask(key_plain),
            "has_secret": bool(sec_plain),
            "base_url": (r["base_url"] if r and r["base_url"] else meta["base"]),
            "last_test": r["last_test"] if r else None,
            "last_status": r["last_status"] if r else None,
        })
    return out


def set_integration(name: str, key: str = None, secret: str = None,
                    base_url: str = None, enabled: bool = None):
    if name not in INTEGRATIONS:
        raise ValueError("Unknown integration.")
    cur = _row(name)
    key_enc = cur["key_enc"] if cur else None
    sec_enc = cur["secret_enc"] if cur else None
    base = cur["base_url"] if cur else None
    en = (bool(cur["enabled"]) if cur else True)
    if key is not None:                      # "" clears the key
        key_enc = secretbox.encrypt(key) if key else None
    if secret is not None:
        sec_enc = secretbox.encrypt(secret) if secret else None
    if base_url is not None:
        base = base_url.strip() or None
    if enabled is not None:
        en = bool(enabled)
    with store.LOCK, store.connect() as c:
        c.execute(
            """INSERT INTO integrations(name,enabled,key_enc,secret_enc,base_url,updated)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(name) DO UPDATE SET
                 enabled=excluded.enabled, key_enc=excluded.key_enc,
                 secret_enc=excluded.secret_enc, base_url=excluded.base_url,
                 updated=excluded.updated""",
            (name, 1 if en else 0, key_enc, sec_enc, base, _now()))


def delete_integration(name: str) -> bool:
    with store.LOCK, store.connect() as c:
        return c.execute("DELETE FROM integrations WHERE name=?", (name,)).rowcount > 0


def get_key(name: str) -> str:
    r = _row(name)
    if not r or not r["enabled"]:
        return ""
    return secretbox.decrypt(r["key_enc"]) if r["key_enc"] else ""


def get_secret(name: str) -> str:
    r = _row(name)
    return secretbox.decrypt(r["secret_enc"]) if r and r["secret_enc"] else ""


def get_base_url(name: str) -> str:
    r = _row(name)
    base = (r["base_url"] if r and r["base_url"]
            else INTEGRATIONS.get(name, {}).get("base", ""))
    # Older saved OpenAI integration rows used the host root. Chat Completions
    # and the models test both require the /v1 API prefix.
    if name == "openai" and base.rstrip("/") == "https://api.openai.com":
        return "https://api.openai.com/v1"
    return base


def _record_test(name: str, ok: bool, detail: str):
    with store.LOCK, store.connect() as c:
        c.execute("UPDATE integrations SET last_test=?, last_status=? WHERE name=?",
                  (_now(), ("ok: " if ok else "fail: ") + detail[:200], name))


def test_integration(name: str) -> dict:
    """Best-effort connection test using the stored credential."""
    meta = INTEGRATIONS.get(name)
    if not meta:
        return {"ok": False, "detail": "unknown integration"}
    key = get_key(name)
    secret = get_secret(name)
    base = get_base_url(name).rstrip("/")
    hdr = {"User-Agent": DEFAULT_UA}
    try:
        if name == "shodan":
            if not key:
                return _fin(name, False, "no API key set")
            r = requests.get(f"{base}/api-info", params={"key": key}, headers=hdr, timeout=10)
            return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
        if name == "censys":
            if not (key and secret):
                return _fin(name, False, "need API ID + secret")
            r = requests.get(f"{base}/api/v1/account", auth=(key, secret), headers=hdr, timeout=10)
            return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
        if name == "hackerone":
            if not (key and secret):
                return _fin(name, False, "need API username + token")
            r = requests.get("https://api.hackerone.com/v1/hackers/programs",
                             params={"page[size]": 1}, auth=(key, secret), headers=hdr, timeout=12)
            return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
        if name in ("bugcrowd", "bugcrowd_eu"):
            if not key:
                return _fin(name, False, "no API authorization token set")
            token = key if key.startswith("Token ") else f"Token {key}"
            r = requests.get(f"{base}/v1/engagements", params={"limit": 1},
                             headers={**hdr, "Authorization": token, "Accept": "application/json"}, timeout=12)
            return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
        if meta["kind"] == "ai":
            if name == "ollama":
                r = requests.get(f"{base}/api/tags", headers=hdr, timeout=10)
                return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
            if not key:
                return _fin(name, False, "no API key set")
            h = dict(hdr); h["Authorization"] = f"Bearer {key}"
            # Some providers' base already carries /v1 (openai, openrouter) — don't
            # double it, or the models probe 404s on an otherwise-valid key.
            models_url = (f"{base}/models" if base.rstrip("/").endswith("/v1")
                          else f"{base}/v1/models")
            r = requests.get(models_url, headers=h, timeout=12)
            return _fin(name, r.status_code == 200, f"HTTP {r.status_code}")
    except requests.RequestException as e:
        return _fin(name, False, type(e).__name__)
    return _fin(name, False, "no test available")


def _fin(name: str, ok: bool, detail: str) -> dict:
    _record_test(name, ok, detail)
    return {"ok": ok, "detail": detail}
