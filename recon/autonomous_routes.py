"""Flask API routes for the Autonomous Pentester Engine."""

from __future__ import annotations

import os
import threading
from typing import Any

from flask import jsonify, request

from . import appsettings, autonomous_memory as mem_mod, store
from .ai import DEFAULT_PROVIDER, PROVIDERS
from .autonomous_engine import EXECUTION_MODES, AutonomousEngine
from .program_scope import ScopeImportError, fetch_program_scope
from .utils import parse_targets


def _resolve_ai_bundle(data: dict[str, Any]) -> dict[str, Any]:
    """Resolve primary + role-specific AI configurations from request & settings."""
    ai_provider = (
        data.get("ai_provider")
        or appsettings.get_setting("default_provider")
        or DEFAULT_PROVIDER
    )
    if ai_provider not in PROVIDERS and not data.get("ai_base_url"):
        ai_provider = DEFAULT_PROVIDER
    pcfg = PROVIDERS.get(ai_provider, {})
    ai_model = (
        (data.get("ai_model") or "").strip()
        or (appsettings.get_setting("default_model") or "").strip()
        or pcfg.get("default_model", "")
    )
    ai_base_url = (data.get("ai_base_url") or "").strip() or appsettings.get_base_url(ai_provider) or None
    ai_verify_tls = not bool(data.get("ai_insecure"))

    def _key_for(prov: str, explicit: str = "") -> str:
        k = (explicit or "").strip()
        if not k:
            k = appsettings.get_key(prov)
        env_var = (PROVIDERS.get(prov) or {}).get("key_env")
        if not k and env_var:
            k = os.environ.get(env_var, "")
        return k

    ai_key = _key_for(ai_provider, data.get("ai_key") or "")

    role_configs: dict[str, dict[str, Any]] = {}
    for role in ("planner", "analysis", "classifier"):
        rp = (data.get(f"{role}_provider") or appsettings.get_setting(f"{role}_provider") or "").strip()
        rm = (data.get(f"{role}_model") or appsettings.get_setting(f"{role}_model") or "").strip()
        if rp or rm:
            prov_eff = rp or ai_provider
            role_configs[role] = {
                "provider": prov_eff,
                "model": rm,
                "api_key": _key_for(prov_eff) if rp else ai_key,
                "base_url": appsettings.get_base_url(prov_eff) if rp else ai_base_url,
            }

    return {
        "ai_provider": ai_provider,
        "ai_model": ai_model,
        "ai_key": ai_key or None,
        "ai_base_url": ai_base_url,
        "ai_verify_tls": ai_verify_tls,
        "role_configs": role_configs,
    }


def register_autonomous_routes(app, lock: threading.RLock, state: dict[str, Any]) -> None:
    """Attach autonomous pentester endpoints to the Flask app."""

    def _active_auto() -> AutonomousEngine | None:
        eng = state.get("auto_engine")
        if isinstance(eng, AutonomousEngine):
            return eng
        return None

    def _launch_engine(eng: AutonomousEngine) -> None:
        cancel = threading.Event()
        with lock:
            state["auto_engine"] = eng
            state["auto_cancel"] = cancel
            state["engine"] = eng
            state["cancel"] = cancel
            state["batch_running"] = True

        def _worker():
            try:
                eng.run(cancel=cancel.is_set)
            finally:
                with lock:
                    state["batch_running"] = False

        threading.Thread(target=_worker, daemon=True).start()

    @app.get("/api/autonomous/profiles")
    def autonomous_profiles():
        return jsonify(profiles=EXECUTION_MODES)

    @app.post("/api/autonomous/scope")
    def autonomous_scope_preview():
        data = request.get_json(force=True, silent=True) or {}
        try:
            scope = fetch_program_scope((data.get("engagement_url") or "").strip())
        except ScopeImportError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(ok=True, scope=scope)

    @app.post("/api/autonomous/start")
    @app.post("/api/autonomous_scan")
    def autonomous_scan():
        data = request.get_json(force=True, silent=True) or {}
        pid = data.get("project_id")
        if not pid or not store.get_project(pid):
            return jsonify(error="Select or create a project first."), 400

        target_str = (data.get("target") or "").strip()
        program_scope = None
        engagement_url = (data.get("engagement_url") or "").strip()
        if engagement_url:
            try:
                # Re-fetch on start so the browser's preview cannot be edited to
                # broaden authorization and so stale program scope fails closed.
                program_scope = fetch_program_scope(engagement_url)
            except ScopeImportError as exc:
                return jsonify(error=str(exc)), 400
            target_str = " ".join(program_scope["scan_targets"])
        # Allow targeting all known targets from project scans if use_project_assets=True
        if not target_str and data.get("use_project_assets"):
            scans = store.list_scans(pid)
            target_str = " ".join({s["target"] for s in scans if s.get("target")})
        if not target_str:
            return jsonify(error="Target required."), 400

        allow_private = bool(data.get("allow_private"))
        parsed = parse_targets(target_str, allow_private=allow_private)
        targets = parsed["targets"]
        if not targets:
            return jsonify(
                error="; ".join(parsed["errors"]) or "Invalid target.",
                warnings=parsed["warnings"],
                skipped=parsed["skipped"],
            ), 400

        profile = (data.get("profile") or "active_controlled").strip()
        if profile not in EXECUTION_MODES:
            profile = "active_controlled"

        ai_cfg = _resolve_ai_bundle(data)
        excluded = [x.strip() for x in (data.get("excluded_assets") or []) if x and x.strip()]
        test_identities = data.get("test_identities") or []
        require_approval = data.get("require_approval")
        if require_approval is None:
            require_approval = bool(appsettings.get_setting("autonomous_approval_required", True))
        rate_limit = max(1, min(20, int(data.get("rate_limit") or 2)))
        timeout = float(data.get("timeout") or 8.0)

        with lock:
            cur_eng = state.get("engine")
            if state.get("batch_running") or (cur_eng and cur_eng.status in ("running", "awaiting_approval")):
                return jsonify(error="An assessment or scan is already running. Stop it first."), 409

            sid = store.create_scan(
                pid,
                targets[0].value if len(targets) == 1 else f"{targets[0].value} (+{len(targets)-1})",
                targets[0].kind,
                f"autonomous:{profile}",
                config={
                    "assessment_mode": "autonomous",
                    "profile": profile,
                    "targets": [t.value for t in targets],
                    "ai_provider": ai_cfg["ai_provider"],
                    "ai_model": ai_cfg["ai_model"],
                    "excluded_assets": excluded,
                    "engagement_url": engagement_url or None,
                    "program_scope": program_scope,
                },
            )
            eng = AutonomousEngine(
                targets,
                project_id=pid,
                scan_id=sid,
                profile=profile,
                allow_private=allow_private,
                excluded_assets=excluded,
                test_identities=test_identities,
                require_approval=bool(require_approval),
                rate_limit=rate_limit,
                timeout=timeout,
                verify_ssl=bool(data.get("verify_ssl")),
                client_org=(data.get("client_org") or "").strip(),
                classification=(data.get("classification") or "CONFIDENTIAL").strip(),
                program_scope=program_scope,
                **ai_cfg,
            )
            _launch_engine(eng)

        return jsonify(
            ok=True,
            scan_id=sid,
            scan_ids=[sid],
            assessment_id=eng.assessment_id,
            project_id=pid,
            target=targets[0].value,
            targets=[t.value for t in targets],
            kind=targets[0].kind,
            profile=profile,
            assessment_mode="autonomous",
            warnings=parsed["warnings"],
            skipped=parsed["skipped"],
        )

    @app.get("/api/autonomous/status")
    def autonomous_status():
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(
                status="idle",
                state="idle",
                phase="scope_validation",
                events=[],
                plan={},
                graph={"nodes": [], "edges": [], "summary": {}},
                candidates=[],
                results={},
            )
        return jsonify(eng.snapshot())

    @app.post("/api/autonomous/pause")
    def autonomous_pause():
        with lock:
            eng = _active_auto()
        if not eng or eng.status not in ("running", "awaiting_approval"):
            return jsonify(error="No running autonomous assessment to pause."), 400
        eng.pause()
        return jsonify(ok=True, state=eng.agent_state.value)

    @app.post("/api/autonomous/resume")
    def autonomous_resume():
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No autonomous assessment loaded."), 400
        if eng.status == "paused":
            eng.resume()
            return jsonify(ok=True, state=eng.agent_state.value)
        return jsonify(error="Assessment is not paused."), 400

    @app.post("/api/autonomous/resume/<int:aid>")
    def autonomous_resume_persisted(aid: int):
        data = request.get_json(force=True, silent=True) or {}
        with lock:
            cur_eng = state.get("engine")
            if state.get("batch_running") or (cur_eng and cur_eng.status in ("running", "awaiting_approval")):
                return jsonify(error="An assessment is already running. Stop it first."), 409
            row = mem_mod.get_assessment(aid)
            if not row:
                return jsonify(error="Assessment not found."), 404
            ai_cfg = _resolve_ai_bundle(data)
            eng = AutonomousEngine.from_assessment_id(
                aid,
                ai_key=ai_cfg["ai_key"],
                ai_provider=ai_cfg["ai_provider"],
                ai_model=ai_cfg["ai_model"],
                ai_base_url=ai_cfg["ai_base_url"],
                ai_verify_tls=ai_cfg["ai_verify_tls"],
                role_configs=ai_cfg["role_configs"],
                verify_ssl=bool(data.get("verify_ssl")),
            )
            if not eng:
                return jsonify(error="Could not restore assessment."), 500
            _launch_engine(eng)
        return jsonify(ok=True, assessment_id=aid, scan_id=eng.scan_id, project_id=eng.project_id)

    @app.post("/api/autonomous/stop")
    def autonomous_stop():
        with lock:
            eng = _active_auto()
            cancel = state.get("auto_cancel") or state.get("cancel")
        if not eng:
            return jsonify(error="No autonomous assessment running."), 400
        if cancel:
            cancel.set()
        eng.stop()
        return jsonify(ok=True, state=eng.agent_state.value)

    @app.post("/api/autonomous/approve")
    def autonomous_approve():
        data = request.get_json(force=True, silent=True) or {}
        approved = bool(data.get("approved", True))
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No active autonomous assessment."), 400
        eng.approve(approved)
        return jsonify(ok=True, approved=approved, state=eng.agent_state.value)

    @app.post("/api/autonomous/candidate/<cid>")
    def autonomous_candidate_update(cid: str):
        data = request.get_json(force=True, silent=True) or {}
        new_state = (data.get("state") or "").strip()
        note = (data.get("note") or "").strip()
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No active autonomous assessment."), 400
        try:
            updated = eng.update_candidate_state(cid, new_state, note=note)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        if not updated:
            return jsonify(error="Candidate not found."), 404
        return jsonify(ok=True, candidate=updated)

    @app.get("/api/projects/<int:pid>/autonomous")
    def project_autonomous_list(pid: int):
        return jsonify(assessments=mem_mod.list_assessments(pid))

    @app.get("/api/autonomous/<int:aid>")
    def get_autonomous(aid: int):
        row = mem_mod.get_assessment(aid)
        if not row:
            return jsonify(error="Assessment not found."), 404
        return jsonify(row)
