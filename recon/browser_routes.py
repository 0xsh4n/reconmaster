"""Flask API for the AI browser workspace.

The browser agent is a deliberately separate workspace from the multi-target
autonomous assessment: one operator-driven Chromium session against one
authorized target, optionally with a freshly created test account and an
operator-supplied OTP / verification link.
"""

from __future__ import annotations

import threading
from typing import Any

from flask import jsonify, request

from .autonomous_routes import _resolve_ai_bundle
from .browser_agent import MANAGER as BROWSER_MANAGER
from .browser_agent import preflight as browser_preflight
from . import offense as offense_mod
from .scope_filter import ScopeFilter
from .utils import parse_targets


def _scope_for(target: str, allow_private: bool) -> tuple[dict[str, Any], Any]:
    parsed = parse_targets(target, allow_private=allow_private)
    if not parsed.get("targets"):
        return {"error": "; ".join(parsed.get("errors") or []) or "Invalid target."}, None
    scope = ScopeFilter(parsed["targets"], allow_private=allow_private)
    return {"parsed": parsed, "targets": parsed["targets"]}, scope


def register_browser_routes(app, lock: threading.RLock, state: dict[str, Any]) -> None:
    @app.post("/api/browser/start")
    def browser_start():
        data = request.get_json(force=True, silent=True) or {}
        raw_target = (data.get("target") or "").strip()
        if not raw_target:
            return jsonify(error="Enter a target URL."), 400
        if "://" not in raw_target:
            raw_target = "https://" + raw_target
        allow_private = bool(data.get("allow_private", True))
        resolved, scope = _scope_for(raw_target, allow_private)
        if scope is None:
            return jsonify(error=resolved["error"]), 400
        if not scope.is_in_scope(raw_target)[0]:
            return jsonify(error=f"Target is outside the authorized scope: "
                                 f"{scope.is_in_scope(raw_target)[1]}"), 400

        ai_cfg = _resolve_ai_bundle(data)
        signup = data.get("signup") if isinstance(data.get("signup"), dict) else None
        login = data.get("login") if isinstance(data.get("login"), dict) else None
        if signup is not None:
            signup = dict(signup)
            if signup.get("auto_inbox") or data.get("auto_inbox"):
                signup["auto_inbox"] = True
                signup["inbox_provider"] = (signup.get("inbox_provider")
                                            or data.get("inbox_provider") or "auto")
            elif not signup.get("email"):
                signup["email"] = offense_mod.DEFAULT_EMAIL
            ident = offense_mod.generate_identity(
                name=signup.get("name") or "",
                username=signup.get("username") or "",
                email=signup.get("email") or "",
            )
            signup.setdefault("password", ident["password"])
            if not signup.get("password"):
                signup["password"] = ident["password"]
            if not signup.get("username"):
                signup["username"] = ident["username"]
            if not signup.get("name"):
                signup["name"] = ident["name"]
            signup.setdefault("auto_verify", True)
        config = {
            "project_id": data.get("project_id"),
            "target": raw_target,
            "start_url": raw_target,
            "scope": scope,
            "allow_private": allow_private,
            "max_pages": data.get("max_pages") or 40,
            "max_depth": data.get("max_depth") or 2,
            "rate_limit": data.get("rate_limit") or 3,
            "timeout": data.get("timeout") or 15,
            "token": (data.get("token") or "").strip(),
            "cookie": (data.get("cookie") or "").strip(),
            "signup": signup,
            "login": login,
            "inbox_provider": data.get("inbox_provider") or "auto",
            "inbox_base_url": (data.get("inbox_base_url") or "").strip(),
        }
        result = BROWSER_MANAGER.start(config, {
            **ai_cfg,
            "ai_provider": ai_cfg.get("ai_provider"),
            "ai_model": ai_cfg.get("ai_model"),
            "ai_key": ai_cfg.get("ai_key"),
            "ai_base_url": ai_cfg.get("ai_base_url"),
            "ai_verify_tls": ai_cfg.get("ai_verify_tls", True),
        })
        if not result.get("ok"):
            return jsonify(error=result.get("error") or "Could not start the browser agent."), 409
        return jsonify(ok=True, job=result["job"])

    @app.get("/api/browser/preflight")
    def browser_preflight_route():
        """Check whether a browser can launch, and how to fix it if not."""
        return jsonify(browser_preflight())

    @app.get("/api/browser/status")
    def browser_status():
        job_id = (request.args.get("job_id") or "").strip() or None
        return jsonify(BROWSER_MANAGER.status(job_id))

    @app.post("/api/browser/verify")
    def browser_verify():
        data = request.get_json(force=True, silent=True) or {}
        result = BROWSER_MANAGER.submit_verification(data.get("value") or "",
                                                     data.get("job_id") or None)
        if not result.get("ok"):
            return jsonify(error=result.get("error") or "Could not submit verification."), 400
        return jsonify(ok=True)

    @app.post("/api/browser/stop")
    def browser_stop():
        result = BROWSER_MANAGER.stop((request.get_json(force=True, silent=True) or {}).get("job_id"))
        if not result.get("ok"):
            return jsonify(error=result.get("error") or "No browser assessment to stop."), 400
        return jsonify(ok=True)
