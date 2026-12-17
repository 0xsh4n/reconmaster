"""Resolve the harness's model config from env or the app's settings database.

Run as a SUBPROCESS by eval/harness.py, deliberately bound to the DEFAULT
database (reconmaster.db) — so the harness process itself can stay bound to the
isolated eval DB while still reading the key the user configured in the app.

Prints exactly one JSON line to stdout (provider/model/base_url/key). The
harness captures that line and never echoes the key; the key flows app DB ->
this subprocess -> harness memory -> the configured model endpoint, and nowhere
else.

Selection order:
  provider : $RECON_EVAL_AI_PROVIDER, else the app's default_provider
  key      : $RECON_EVAL_AI_KEY, else the app's stored key for that provider,
             else that provider's key_env
  model    : $RECON_EVAL_AI_MODEL, else the app's default_model if it belongs to
             the chosen provider, else that provider's own default_model
  base_url : $RECON_EVAL_AI_BASE_URL, else the app's stored base URL
"""

import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from recon import appsettings, ai  # noqa: E402


def main() -> int:
    prov = (os.environ.get("RECON_EVAL_AI_PROVIDER")
            or appsettings.get_setting("default_provider")
            or ai.DEFAULT_PROVIDER)
    env_name = (ai.PROVIDERS.get(prov) or {}).get("key_env") or ""
    key = (os.environ.get("RECON_EVAL_AI_KEY")
           or appsettings.get_key(prov)
           or (os.environ.get(env_name) if env_name else "")
           or "")
    model = os.environ.get("RECON_EVAL_AI_MODEL") or ""
    if not model:
        stored_model = appsettings.get_setting("default_model") or ""
        stored_prov = appsettings.get_setting("default_provider") or ""
        model = (stored_model if stored_prov == prov
                 else ((ai.PROVIDERS.get(prov) or {}).get("default_model") or ""))
    base = (os.environ.get("RECON_EVAL_AI_BASE_URL")
            or appsettings.get_base_url(prov) or None)
    print(json.dumps({"provider": prov, "model": model, "base_url": base,
                      "key": key, "has_key": bool(key)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
