"""Tests for OpenRouter provider integration + exact USD cost accounting.

Run:  python t_openrouter.py

Offline — the OpenRouter HTTP transport is stubbed. Verifies:
  1. OpenRouter is a first-class provider (ai.PROVIDERS + provider_meta).
  2. usage.cost from the gateway becomes the EXACT reported cost (cost_exact).
  3. Attribution headers are attached for OpenRouter only (no user/machine data).
  4. analyze() + structured_chat() drive the OpenAI-compatible endpoint and
     surface token usage + exact dollar cost.
  5. appsettings exposes the openrouter integration, and the AI connection test
     hits the right /models URL without double-prefixing /v1 (openai + openrouter).
"""

from __future__ import annotations

import json
import pathlib
import tempfile

_TMP = pathlib.Path(tempfile.mkdtemp())

from recon import appsettings, secretbox, store  # noqa: E402

store.DB_PATH = _TMP / "or_test.db"
secretbox._KEY_PATH = _TMP / "instance" / "secret.key"
secretbox._FERNET = None
store.init_db()
appsettings.init_db()

from recon import ai as ai_mod  # noqa: E402


class _FakeResp:
    def __init__(self, status: int, payload: dict):
        self.status_code = status
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def _install_fake_chat(content: str, cost: float = 0.000484):
    captured: dict = {}

    def fake_post(url, headers=None, json=None, timeout=None, verify=None, **kw):
        captured["url"] = url
        captured["headers"] = headers or {}
        captured["payload"] = json
        return _FakeResp(200, {
            "id": "gen-123",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 28, "completion_tokens": 120,
                      "total_tokens": 148, "cost": cost},
        })

    ai_mod.requests.post = fake_post
    return captured


def test_provider_registered():
    assert "openrouter" in ai_mod.PROVIDERS
    p = ai_mod.PROVIDERS["openrouter"]
    assert p["base_url"] == "https://openrouter.ai/api/v1"
    assert p["needs_key"] is True and p["key_env"] == "OPENROUTER_API_KEY"
    meta = ai_mod.provider_meta()
    assert "openrouter" in meta and meta["openrouter"]["label"] == "OpenRouter"
    # No secrets leak into the frontend view.
    assert "key_env" in meta["openrouter"] and "api_key" not in meta["openrouter"]
    print("openrouter provider registered + exposed via provider_meta OK")


def test_exact_cost_normalisation():
    u = ai_mod._usage_summary("openrouter", "deepseek/deepseek-chat", {
        "prompt_tokens": 28, "completion_tokens": 120, "total_tokens": 148,
        "cost": 0.000484,
    })
    assert u["total_tokens"] == 148
    assert u["estimated_cost_usd"] == 0.000484
    assert u["cost_exact"] is True
    assert "exact" in u["cost_note"].lower()

    # DeepSeek path (no cost field) stays an estimate — unchanged behaviour.
    d = ai_mod._usage_summary("deepseek", "deepseek-flash",
                              {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150})
    assert d.get("cost_exact") is None
    assert d["estimated_cost_usd"] is not None
    print("exact-cost normalisation (openrouter) + estimate fallback (deepseek) OK")


def test_attribution_headers():
    h = ai_mod._extra_headers("openrouter", "https://openrouter.ai/api/v1")
    assert h.get("X-Title") == "ReconMaster"
    assert h.get("HTTP-Referer", "").startswith("https://")
    # Not attached for other providers.
    assert ai_mod._extra_headers("deepseek", "https://api.deepseek.com") == {}
    # No user/machine identifiers.
    blob = json.dumps(h).lower()
    for leaked in ("intuitor", "@gmail", "sajmal", "c:\\"):
        assert leaked not in blob, h
    print("attribution headers attached for openrouter only, no PII OK")


def test_analyze_drives_endpoint_and_cost():
    cap = _install_fake_chat("## Attack Surface Summary\nLooks exposed.")
    res = ai_mod.analyze({"target": "example.com", "kind": "domain"},
                         api_key="sk-or-test", provider="openrouter")
    assert res["error"] is None, res
    assert res["provider"] == "openrouter"
    assert res["markdown"].startswith("## Attack Surface Summary")
    assert cap["url"] == "https://openrouter.ai/api/v1/chat/completions", cap["url"]
    assert cap["headers"].get("Authorization") == "Bearer sk-or-test"
    assert cap["headers"].get("X-Title") == "ReconMaster"
    assert res["usage"]["estimated_cost_usd"] == 0.000484
    assert res["usage"]["cost_exact"] is True
    print("analyze(): openrouter endpoint + auth + attribution + exact cost OK")


def test_structured_chat_cost():
    cap = _install_fake_chat('{"decision":"proceed","confidence":0.9}')
    out = ai_mod.structured_chat(
        "Return JSON.", {"x": 1}, role="planner",
        provider="openrouter", api_key="sk-or-test",
        required_keys=("decision",),
    )
    assert out["error"] is None, out
    assert out["data"]["decision"] == "proceed"
    assert out["usage"]["estimated_cost_usd"] == 0.000484
    assert out["usage"]["cost_exact"] is True
    assert cap["headers"].get("X-Title") == "ReconMaster"
    print("structured_chat(): openrouter JSON + exact cost + attribution OK")


def test_settings_integration_and_models_url():
    names = {i["name"] for i in appsettings.list_integrations()}
    assert "openrouter" in names, names
    row = next(i for i in appsettings.list_integrations() if i["name"] == "openrouter")
    assert row["kind"] == "ai"
    assert row["base_url"] == "https://openrouter.ai/api/v1"

    # Connection test must probe /models once, not /v1/v1/models.
    seen: dict = {}

    def fake_get(url, headers=None, params=None, timeout=None, **kw):
        seen["url"] = url
        return _FakeResp(200, {"data": []})

    orig = appsettings.requests.get
    appsettings.requests.get = fake_get
    try:
        appsettings.set_integration("openrouter", key="sk-or-test")
        r = appsettings.test_integration("openrouter")
        assert r["ok"] is True, r
        assert seen["url"] == "https://openrouter.ai/api/v1/models", seen["url"]

        # openai base already carries /v1 — must not become /v1/v1/models.
        appsettings.set_integration("openai", key="sk-test")
        appsettings.test_integration("openai")
        assert seen["url"] == "https://api.openai.com/v1/models", seen["url"]

        # deepseek base is the host root — /v1 is appended once.
        appsettings.set_integration("deepseek", key="sk-test")
        appsettings.test_integration("deepseek")
        assert seen["url"] == "https://api.deepseek.com/v1/models", seen["url"]
    finally:
        appsettings.requests.get = orig
    print("appsettings openrouter integration + /models URL (no double /v1) OK")


if __name__ == "__main__":
    print("OpenRouter integration QA suite:")
    test_provider_registered()
    test_exact_cost_normalisation()
    test_attribution_headers()
    test_analyze_drives_endpoint_and_cost()
    test_structured_chat_cost()
    test_settings_integration_and_models_url()
    print("ALL PASSED")
