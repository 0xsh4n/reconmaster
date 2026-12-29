"""Self-test for the local coding-agent (CLI) brain transport in recon.ai.

Offline/deterministic — no real agent CLI and no network. A fake agent
(``python -c ...``) stands in for claude / codex / opencode to prove: stdin
piping, "{prompt}" argument substitution, the reasoning-engine guard prefix,
model-flag / env-override command building, missing-binary and non-zero-exit
error handling, and end-to-end routing through structured_chat() and analyze().

    python -m eval._cliagent_selftest
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import ai  # noqa: E402

PY = sys.executable
CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def cfg(cmd, **extra):
    base = {"label": "Fake", "transport": "cli", "cmd": cmd, "model_flag": "--model",
            "base_url": "", "default_model": "", "needs_key": False, "key_env": None,
            "timeout": 30.0, "max_tokens": 0}
    base.update(extra)
    return base


ECHO_STDIN = "import sys; sys.stdout.write(sys.stdin.read())"
ECHO_ARG = "import sys; sys.stdout.write(sys.argv[1])"
PRINT_JSON = "import sys; sys.stdin.read(); sys.stdout.write('{\"decision\":\"probe\",\"tool\":\"injection_probe\"}')"
PRINT_MD = "import sys; sys.stdin.read(); sys.stdout.write('## Attack Surface Summary\\nlooks exposed')"
FAIL = "import sys; sys.stderr.write('boom'); sys.exit(3)"

# ════════════════════════════════════════════ stdin transport + guard prefix
r = ai._cli_agent("fake", cfg([PY, "-c", ECHO_STDIN]), "SYSTEXT", "USERTEXT", model="", timeout=30)
check(r["error"] is None, f"stdin agent ran: {r['error']}")
check("reasoning engine" in r["content"], "guard prefix is prepended to the prompt")
check("SYSTEXT" in r["content"] and "USERTEXT" in r["content"], "system+user reach the CLI via stdin")

# ════════════════════════════════════════════ {prompt} argument transport
r = ai._cli_agent("fake", cfg([PY, "-c", ECHO_ARG, "{prompt}"]), "SYSX", "USERX", model="", timeout=30)
check(r["error"] is None and "USERX" in r["content"], "prompt passed as {prompt} argument")

# ════════════════════════════════════════════ command building (model flag / env override)
argv = ai._cli_command("claude_code", ai.PROVIDERS["claude_code"], "opus")
check(argv[:4] == ["claude", "-p", "--output-format", "text"], "base argv preserved")
check("--model" in argv and "opus" in argv, "model flag appended when a model is chosen")
argv_none = ai._cli_command("claude_code", ai.PROVIDERS["claude_code"], "")
check("--model" not in argv_none, "no model flag when model is empty (CLI uses its own default)")
oc = ai._cli_command("opencode", ai.PROVIDERS["opencode"], "x/y")
check("{prompt}" in oc and "--model" in oc, "opencode keeps {prompt} and appends model flag")
os.environ["RECONMASTER_FAKE_CMD"] = "mytool run --flag"
check(ai._cli_command("fake", cfg(["ignored"]), "") == ["mytool", "run", "--flag"], "env override replaces command")
del os.environ["RECONMASTER_FAKE_CMD"]

# ════════════════════════════════════════════ error handling
r = ai._cli_agent("fake", cfg(["definitely_not_a_real_binary_xyz_123"]), "s", "u", model="", timeout=10)
check(r["error"] and "not found" in r["error"].lower(), "missing binary -> helpful 'not found' error")
r = ai._cli_agent("fake", cfg([PY, "-c", FAIL]), "s", "u", model="", timeout=15)
check(r["error"] and "exited 3" in r["error"] and "boom" in r["error"], "non-zero exit surfaces code + stderr")

# ════════════════════════════════════════════ end-to-end: structured_chat (ReAct brain path)
ai.PROVIDERS["test_cli"] = cfg([PY, "-c", PRINT_JSON], label="Test CLI")
try:
    out = ai.structured_chat("decide the next step", {"surface": ["/login"]},
                             provider="test_cli", timeout=30)
    check(out["error"] is None, f"structured_chat via CLI ok: {out['error']}")
    check(isinstance(out["data"], dict) and out["data"].get("decision") == "probe",
          f"structured_chat parsed CLI JSON: {out['data']}")
finally:
    ai.PROVIDERS.pop("test_cli", None)

# ════════════════════════════════════════════ end-to-end: analyze (report analyst path)
ai.PROVIDERS["test_cli_md"] = cfg([PY, "-c", PRINT_MD], label="Test CLI MD")
try:
    res = ai.analyze({"target": "x"}, provider="test_cli_md", timeout=30)
    check(res["error"] is None and "Attack Surface Summary" in res["markdown"],
          f"analyze via CLI returns markdown: {res.get('error')}")
finally:
    ai.PROVIDERS.pop("test_cli_md", None)

# ════════════════════════════════════════════ registry / provider_meta
meta = ai.provider_meta()
for p in ("claude_code", "codex", "opencode"):
    check(p in meta, f"{p} registered")
    check(meta[p]["needs_key"] is False, f"{p} needs no API key")
    check(meta[p]["transport"] == "cli", f"{p} transport is cli")

print(f"cli-agent self-test PASS ({CHECKS} asserts)")
