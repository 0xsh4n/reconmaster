"""Flask API routes for the Autonomous Pentester Engine."""

from __future__ import annotations

import os
import threading
from typing import Any

from flask import jsonify, request

from . import apiimport, appsettings, jobqueue, run_service, store, worker, writeup_learn
from . import offense as offense_mod
from .ai import DEFAULT_PROVIDER, PROVIDERS
from .autonomous_engine import (EXECUTION_MODES, AutonomousEngine,
                                capability_catalogue, phase_catalogue)
from .autonomous_coordinator import AutonomousCoordinator
from .program_scope import ScopeImportError, fetch_program_scope
from .subagents import MANAGER as SUBAGENT_MANAGER
from .utils import MAX_TARGETS, Target, dedupe, parse_targets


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


def _sanitize_signup(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Normalize the live signup / inbox / OTP harness options.

    Returns ``(signup, otp_bruteforce)``. The default email is the operator's
    Bugcrowd researcher alias; ``auto_inbox`` switches to a disposable mailbox.
    """
    raw = data.get("signup")
    src = dict(raw) if isinstance(raw, dict) else {}
    for key in ("signup_url", "email", "auto_inbox", "inbox_provider",
                "inbox_base_url", "verify_url", "verify_field", "verify_timeout",
                "otp_bruteforce", "max_bruteforce"):
        if key not in src and key in data:
            src[key] = data.get(key)
    signup: dict[str, Any] = {}
    str_keys = ("signup_url", "method", "email", "inbox_provider",
                "inbox_base_url", "verify_url", "verify_field", "name",
                "username", "password")
    for key in str_keys:
        if isinstance(src.get(key), str):
            val = src[key].strip()
            if val:
                signup[key] = val if key != "method" else val.upper()
    for key in ("enabled", "auto_inbox", "force_verify", "otp_bruteforce",
                "probe_signup_paths"):
        if key in src:
            signup[key] = bool(src.get(key))
    for key in ("verify_timeout", "code_length", "max_bruteforce"):
        if src.get(key) not in (None, ""):
            try:
                signup[key] = float(src[key]) if key == "verify_timeout" else int(src[key])
            except (TypeError, ValueError):
                pass
    for key in ("params", "verify_params"):
        if isinstance(src.get(key), (list, tuple)):
            signup[key] = [str(x).strip() for x in src[key] if str(x).strip()][:60]
    if isinstance(src.get("fields"), dict):
        signup["fields"] = {str(k): v for k, v in src["fields"].items() if str(k).strip()}
    if not signup.get("email") and not signup.get("auto_inbox"):
        signup["email"] = offense_mod.DEFAULT_EMAIL
    if signup.get("inbox_provider"):
        signup["inbox_provider"] = signup["inbox_provider"].lower()
    otp_bruteforce = bool(signup.get("otp_bruteforce")
                          or data.get("otp_bruteforce"))
    return signup, otp_bruteforce


def _ai_request_subset(data: dict[str, Any]) -> dict[str, Any]:
    """The non-secret request fields needed to RE-resolve the model on a resume.

    Deliberately excludes ``ai_key`` and any per-role key: keys are re-resolved
    from app settings when the coordinator is rebuilt, so none is written to the
    durable job spec."""
    keep: dict[str, Any] = {}
    for k in ("ai_provider", "ai_model", "ai_base_url", "ai_insecure"):
        if data.get(k) is not None:
            keep[k] = data[k]
    for role in ("planner", "analysis", "classifier"):
        for suf in ("_provider", "_model"):
            kk = role + suf
            if data.get(kk) is not None:
                keep[kk] = data[kk]
    return keep


def register_autonomous_routes(app, lock: threading.RLock, state: dict[str, Any]) -> None:
    """Attach autonomous pentester endpoints to the Flask app."""

    def _active_auto() -> AutonomousEngine | AutonomousCoordinator | None:
        eng = state.get("auto_engine")
        if isinstance(eng, (AutonomousEngine, AutonomousCoordinator)):
            return eng
        return None

    # --- Phase 6: queue-backed launch -------------------------------------
    # Launches are enqueued as durable jobs and executed by a single in-process
    # worker, so the live coordinator still runs in THIS process (status / pause
    # / approve endpoints keep reading state["auto_engine"] unchanged) while the
    # job row gives durability and a path to extra worker processes later.
    _job_builds: dict[int, tuple] = {}   # job_id -> (eng, cancel) handoff (first run)

    def _build_coordinator_from_spec(spec: dict[str, Any]) -> AutonomousCoordinator:
        """Rebuild a coordinator from a secret-free launch spec (resume path).

        AI keys are re-resolved from app settings here, never read from the spec,
        so no credential is ever persisted in the queue. Credentials supplied only
        in memory for the first run (e.g. test identities) are absent on resume."""
        allow_private = bool(spec.get("allow_private"))
        parsed = parse_targets(spec.get("target_str") or "", allow_private=allow_private, resolve=True)
        targets = parsed.get("targets") or []
        if not targets:
            raise ScopeImportError("no parseable targets for resume")
        ai_cfg = _resolve_ai_bundle(spec.get("ai_request") or {})
        base = dict(spec.get("engine_options_base") or {})
        eng = AutonomousCoordinator(
            targets,
            scan_id=spec.get("scan_id"),
            project_id=spec.get("project_id"),
            proxy_manager=state.get("interceptor"),
            proxy_state=state,
            intercept_store=state.get("intercept_store"),
            engine_options={
                "profile": spec.get("profile") or "active_controlled",
                "allow_private": allow_private, **base,
                "program_scope": spec.get("program_scope"), **ai_cfg,
            },
        )
        seeds = spec.get("control_seeds") or {}
        if seeds.get("disabled_caps") or seeds.get("skip_phases"):
            eng.controls.seed(disabled_caps=seeds.get("disabled_caps") or [],
                              skip_phases=seeds.get("skip_phases") or [])
        return eng

    def _build_fn(job: dict[str, Any]):
        """Resolve the coordinator for a claimed job: the in-memory handoff on the
        first run (preserving the cancel the route published), else a rebuild."""
        built = _job_builds.pop(job.get("id"), None)
        if built is not None:
            return built
        spec = (job.get("options") or {}).get("spec")
        if not spec:
            return None
        try:
            return _build_coordinator_from_spec(spec), threading.Event()
        except Exception:
            return None

    _run_fn = run_service.build_run_fn(state, lock, _build_fn)
    _launch_worker = worker.Worker(_run_fn, poll_s=0.5)
    _worker_started = {"v": False}

    def _ensure_worker() -> None:
        with lock:
            if _worker_started["v"]:
                return
            _worker_started["v"] = True
        threading.Thread(target=_launch_worker.serve, daemon=True,
                         name="dast-launch-worker").start()

    def _launch_engine(eng: AutonomousEngine | AutonomousCoordinator, spec: dict[str, Any]) -> int:
        """Register the (already built) coordinator live, enqueue a durable job for
        it, and hand the built object to the in-process worker to run."""
        cancel = threading.Event()
        run_service.register_engine(state, lock, eng, cancel)
        job_id = jobqueue.enqueue(
            target=spec.get("target_str") or "",
            profile=spec.get("profile") or "active_controlled",
            project_id=spec.get("project_id"),
            scan_id=spec.get("scan_id"),
            assessment_id=getattr(eng, "assessment_id", None),
            options={"spec": spec},
        )
        _job_builds[job_id] = (eng, cancel)
        _ensure_worker()
        return job_id

    def _manual_scope(data: dict[str, Any], *, resolve: bool = False) -> tuple[dict[str, Any], list[Target], dict[str, Any]]:
        raw_targets = data.get("targets", data.get("target", ""))
        if isinstance(raw_targets, list):
            raw_targets = "\n".join(str(x) for x in raw_targets if str(x).strip())
        allow_private = bool(data.get("allow_private"))
        parsed = parse_targets(str(raw_targets or ""), allow_private=allow_private, resolve=resolve)
        if parsed["errors"]:
            raise ScopeImportError("Invalid manual target input: " + "; ".join(parsed["errors"]))
        if not parsed["targets"]:
            raise ScopeImportError("Enter at least one valid domain, subdomain, URL, IP, or CIDR target.")
        targets = list(parsed["targets"])
        entries = [{"asset": t.url or t.value, "type": "manual", "instruction": "Operator-supplied target",
                    "eligible": True, "supported": True, "scan_target": t.url or t.value}
                   for t in targets]
        include_subdomains = bool(data.get("include_subdomains"))
        roots = sorted({t.registered_domain or t.value for t in targets if t.kind == "domain"})
        if include_subdomains:
            from .passive import gather_subdomains
            found: set[str] = set()
            for root in roots:
                found.update(gather_subdomains(root).get("subdomains", []))
            for host in sorted(found):
                if any(host == root or host.endswith("." + root) for root in roots):
                    if host not in {t.value for t in targets}:
                        discovered = parse_targets(host, allow_private=allow_private, resolve=resolve)
                        if discovered["targets"]:
                            targets.extend(discovered["targets"])
                        entries.append({"asset": host, "type": "discovered subdomain",
                                        "instruction": "Passive discovery candidate; included by the operator's subdomain expansion choice.",
                                        "eligible": True, "supported": True, "scan_target": host})
                if len(targets) >= MAX_TARGETS:
                    break
        exclusions = data.get("excluded_assets") or []
        if isinstance(exclusions, str):
            exclusions = [x.strip() for x in exclusions.replace(",", "\n").splitlines() if x.strip()]
        exclusions = list(dict.fromkeys(str(x).strip().lower() for x in exclusions if str(x).strip()))
        def is_excluded(target: Target) -> bool:
            values = (target.value.lower().rstrip("."), (target.url or "").lower().rstrip("/"))
            for exclusion in exclusions:
                excluded_raw = exclusion.split("://", 1)[-1].split("/", 1)[0].lower().rstrip(".")
                wildcard = excluded_raw.startswith("*.")
                excluded_host = excluded_raw[2:] if wildcard else excluded_raw
                if any(value == exclusion or value == excluded_host
                       or value.endswith("." + excluded_host) for value in values if value):
                    return True
            return False
        targets = [t for t in targets if not is_excluded(t)]
        if not targets:
            raise ScopeImportError("Every target was excluded; nothing can be assessed.")
        entries = [x for x in entries if not any(
            x["asset"].lower() == ex or x["asset"].lower().endswith("." + ex)
            for ex in exclusions
        )]
        in_scope = [{"asset": x["asset"], "type": x["type"], "instruction": x["instruction"],
                     "eligible": True, "supported": True} for x in entries]
        for root in roots:
            if include_subdomains:
                in_scope.append({"asset": "*." + root, "type": "wildcard domain",
                                 "instruction": "Manual authorization provided for subdomains under this root.",
                                 "eligible": True, "supported": True})
        scope = {"platform": "manual", "name": "Manual target scope", "url": "",
                 "updated_at": None, "in_scope": in_scope,
                 "out_of_scope": [{"asset": x, "type": "operator exclusion", "eligible": False,
                                   "supported": False} for x in exclusions],
                 "rules": [], "scan_targets": dedupe([t.url or t.value for t in targets]),
                 "include_subdomains": include_subdomains, "allow_private": allow_private,
                 "excluded_assets": exclusions}
        parsed["targets"] = targets
        return scope, targets, parsed

    def _wildcard_roots(scope: dict[str, Any]) -> set[str]:
        return {str(item.get("asset", ""))[2:].lower().rstrip(".")
                for item in scope.get("in_scope", [])
                if str(item.get("asset", "")).startswith("*.")}

    @app.post("/api/autonomous/scope")
    def autonomous_scope_preview():
        data = request.get_json(force=True, silent=True) or {}
        engagement_url = (data.get("engagement_url") or "").strip()
        try:
            if engagement_url:
                scope = fetch_program_scope(engagement_url)
                if data.get("include_subdomains"):
                    from .passive import gather_subdomains
                    roots = _wildcard_roots(scope)
                    found = set()
                    for root in roots:
                        found.update(gather_subdomains(root).get("subdomains", []))
                    eligible = [x.get("asset", "") for x in scope.get("in_scope", []) if x.get("eligible")]
                    excluded = [x.get("asset", "") for x in scope.get("out_of_scope", [])]
                    allowed = []
                    for host in sorted(found):
                        in_program = any(
                            (a.startswith("*.") and (host == a[2:] or host.endswith("." + a[2:])))
                            or host == a for a in eligible
                        )
                        out_program = any(
                            (a.startswith("*.") and (host == a[2:] or host.endswith("." + a[2:])))
                            or host == a for a in excluded
                        )
                        if in_program and not out_program:
                            allowed.append(host)
                    scope["scan_targets"] = dedupe(scope["scan_targets"] + allowed)[:MAX_TARGETS]
                    scope["discovered_subdomains"] = allowed
            else:
                scope, _, parsed = _manual_scope(data)
                scope["warnings"] = parsed["warnings"]
        except ScopeImportError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(ok=True, scope=scope)

    @app.post("/api/autonomous/import-spec")
    def autonomous_import_spec():
        """Parse an OpenAPI/Swagger or Postman (JSON) spec into a seedable
        endpoint surface. Scope is NOT enforced here — the engine's ScopeGuard
        filters imported endpoints to authorized hosts before anything runs."""
        data = request.get_json(force=True, silent=True) or {}
        spec = data.get("spec")
        if not spec:
            return jsonify(error="Paste an OpenAPI/Swagger or Postman collection (JSON)."), 400
        if isinstance(spec, str) and len(spec) > 4_000_000:
            return jsonify(error="Spec too large (4 MB limit)."), 400
        result = apiimport.parse(spec, base_url=(data.get("base_url") or "").strip() or None)
        preview = [
            {"method": e["method"], "url": e["url"], "path": e["path"],
             "params": e["params"], "sensitive": e["sensitive"]}
            for e in result["endpoints"][:200]
        ]
        return jsonify(
            ok=result["ok"], kind=result["kind"], title=result["title"],
            version=result["version"], base=result["base"], count=result["count"],
            hosts=result["hosts"], endpoints=preview,
            seed_urls=result["seed_urls"][:200], param_names=result["param_names"][:300],
            errors=result["errors"],
        )

    @app.post("/api/autonomous/start")
    def autonomous_scan():
        data = request.get_json(force=True, silent=True) or {}
        pid = data.get("project_id")
        if not pid or not store.get_project(pid):
            return jsonify(error="Select or create a project first."), 400

        target_str = data.get("targets") or data.get("target") or ""
        if isinstance(target_str, list):
            target_str = "\n".join(str(x) for x in target_str if str(x).strip())
        target_str = str(target_str).strip()
        program_scope = None
        engagement_url = (data.get("engagement_url") or "").strip()
        parsed = None
        if engagement_url:
            try:
                # Re-fetch on start so the browser's preview cannot be edited to
                # broaden authorization and so stale program scope fails closed.
                program_scope = fetch_program_scope(engagement_url)
            except ScopeImportError as exc:
                return jsonify(error=str(exc)), 400
            target_str = " ".join(program_scope["scan_targets"])
            if data.get("include_subdomains"):
                from .passive import gather_subdomains
                roots = _wildcard_roots(program_scope)
                eligible = [x.get("asset", "") for x in program_scope.get("in_scope", []) if x.get("eligible")]
                excluded_scope = [x.get("asset", "") for x in program_scope.get("out_of_scope", [])]
                found = set()
                for root in roots:
                    found.update(gather_subdomains(root).get("subdomains", []))
                additions = []
                for host in sorted(found):
                    in_program = any((a.startswith("*.") and (host == a[2:] or host.endswith("." + a[2:])))
                                     or host == a for a in eligible)
                    out_program = any((a.startswith("*.") and (host == a[2:] or host.endswith("." + a[2:])))
                                      or host == a for a in excluded_scope)
                    if in_program and not out_program:
                        additions.append(host)
                target_str = " ".join(dedupe(target_str.split() + additions)[:MAX_TARGETS])
        else:
            try:
                program_scope, manual_targets, parsed = _manual_scope(data, resolve=True)
            except ScopeImportError as exc:
                return jsonify(error=str(exc)), 400
            target_str = " ".join(t.url or t.value for t in manual_targets)
        if not target_str:
            return jsonify(error="Target required."), 400

        allow_private = bool(data.get("allow_private"))
        if parsed is None:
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
        excluded_raw = data.get("excluded_assets") or []
        if isinstance(excluded_raw, str):
            excluded_raw = [x.strip() for x in excluded_raw.replace(",", "\n").splitlines() if x.strip()]
        excluded = [str(x).strip() for x in excluded_raw if str(x).strip()]
        if excluded:
            def excluded_target(target: Target) -> bool:
                host = target.value.lower().rstrip(".")
                url = (target.url or "").lower().rstrip("/")
                for item in excluded:
                    blocked = item.lower().split("://", 1)[-1].split("/", 1)[0].rstrip(".")
                    if blocked.startswith("*."):
                        blocked = blocked[2:]
                    if host == blocked or host.endswith("." + blocked) or url == item.lower().rstrip("/"):
                        return True
                return False
            targets = [t for t in targets if not excluded_target(t)]
            if not targets:
                return jsonify(error="Every target was excluded; nothing can be assessed."), 400
        test_identities = [i for i in (data.get("test_identities") or []) if isinstance(i, dict)][:5]
        signup_opts, otp_bruteforce = _sanitize_signup(data)
        signup_durable = {k: v for k, v in signup_opts.items() if k != "password"}
        offense_email = str(signup_opts.get("email") or offense_mod.DEFAULT_EMAIL)
        inbox_provider = str(signup_opts.get("inbox_provider")
                             or data.get("inbox_provider") or "auto")
        inbox_base_url = str(signup_opts.get("inbox_base_url")
                             or data.get("inbox_base_url") or "").strip()
        imported_endpoints = [
            {"url": str(e.get("url") or ""), "method": str(e.get("method") or "GET")[:8],
             "params": [str(x) for x in (e.get("params") or [])][:40]}
            for e in (data.get("imported_endpoints") or [])
            if isinstance(e, dict) and e.get("url") and "://" in str(e.get("url"))
        ][:500]
        require_approval = data.get("require_approval")
        if require_approval is None:
            require_approval = bool(appsettings.get_setting("autonomous_approval_required", True))
        rate_limit = max(1, min(20, int(data.get("rate_limit") or appsettings.get_setting("default_rate") or 2)))
        timeout = max(2.0, min(60.0, float(data.get("timeout") or appsettings.get_setting("default_timeout") or 8.0)))
        # Operator master-spider discovery toggles (optional). Only keys the
        # operator actually set are forwarded; absent keys keep the engine
        # default (profile-driven for probe_common).
        spider_opts: dict[str, Any] = {}
        _so = data.get("spider_options")
        if isinstance(_so, dict):
            for _k in ("discover_sitemap", "probe_common", "parse_api_docs"):
                if _so.get(_k) is not None:
                    spider_opts[_k] = bool(_so.get(_k))
            if _so.get("max_per_template") is not None:
                try:
                    spider_opts["max_per_template"] = max(1, min(20, int(_so.get("max_per_template"))))
                except (TypeError, ValueError):
                    pass

        with lock:
            cur_eng = state.get("engine")
            if (state.get("batch_running")
                    or (cur_eng and cur_eng.status in ("running", "awaiting_approval"))
                    or run_service.active_job_count() > 0):
                return jsonify(error="An assessment or scan is already running. Stop it first."), 409

            sid = store.create_scan(
                pid,
                targets[0].value if len(targets) == 1 else f"{targets[0].value} (+{len(targets)-1} targets)",
                "multi-target" if len(targets) > 1 else targets[0].kind,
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
                    "include_subdomains": bool(data.get("include_subdomains")),
                    "allow_private": allow_private,
                    "signup_enabled": signup_opts.get("enabled", True),
                    "signup_email": offense_email,
                    "otp_bruteforce": otp_bruteforce,
                },
            )
            eng = AutonomousCoordinator(
                targets,
                scan_id=sid,
                project_id=pid,
                proxy_manager=state.get("interceptor"),
                proxy_state=state,
                intercept_store=state.get("intercept_store"),
                engine_options={
                    "profile": profile, "allow_private": allow_private,
                    "excluded_assets": excluded, "test_identities": test_identities,
                    "imported_endpoints": imported_endpoints,
                    "require_approval": bool(require_approval), "rate_limit": rate_limit,
                    "timeout": timeout, "verify_ssl": bool(data.get("verify_ssl")),
                    "client_org": (data.get("client_org") or "").strip(),
                    "classification": (data.get("classification") or "CONFIDENTIAL").strip(),
                    "program_scope": program_scope,
                    "offense_email": offense_email,
                    "signup": signup_opts,
                    "inbox_provider": inbox_provider,
                    "inbox_base_url": inbox_base_url,
                    "otp_bruteforce": otp_bruteforce,
                    "spider_options": spider_opts,
                    **ai_cfg,
                },
            )
            # Pre-run operator toggles: capabilities/phases disabled from the
            # launch form never run for this assessment.
            disabled_caps = [str(x) for x in (data.get("disabled_capabilities") or []) if str(x).strip()]
            skip_phases = [str(x) for x in (data.get("skip_phases") or []) if str(x).strip()]
            if disabled_caps or skip_phases:
                eng.controls.seed(disabled_caps=disabled_caps, skip_phases=skip_phases)
            # Durable, secret-free spec for the queue. test_identities are NOT
            # persisted (they carry login credentials); the first run uses the
            # in-memory coordinator built above, so a resume runs without them.
            spec = run_service.make_launch_spec(
                project_id=pid, scan_id=sid, target_str=target_str, profile=profile,
                allow_private=allow_private, program_scope=program_scope,
                engine_options_base={
                    "excluded_assets": excluded, "imported_endpoints": imported_endpoints,
                    "require_approval": bool(require_approval), "rate_limit": rate_limit,
                    "timeout": timeout, "verify_ssl": bool(data.get("verify_ssl")),
                    "client_org": (data.get("client_org") or "").strip(),
                    "classification": (data.get("classification") or "CONFIDENTIAL").strip(),
                    "offense_email": offense_email,
                    "signup": signup_durable,
                    "inbox_provider": inbox_provider,
                    "inbox_base_url": inbox_base_url,
                    "otp_bruteforce": otp_bruteforce,
                    "spider_options": spider_opts,
                },
                ai_request=_ai_request_subset(data),
                control_seeds={"disabled_caps": disabled_caps, "skip_phases": skip_phases},
            )
            _launch_engine(eng, spec)

        return jsonify(
            ok=True,
            scan_id=sid,
            scan_ids=[sid],
            assessment_id=getattr(eng, "assessment_id", None),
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

    @app.get("/api/subagents")
    def subagents_list():
        """Live subagent roster for the sidebar and the assessment subagent tab."""
        project_id = request.args.get("project_id", type=int)
        scan_id = request.args.get("scan_id", type=int)
        limit = max(1, min(100, request.args.get("limit", default=40, type=int)))
        rows = SUBAGENT_MANAGER.list(project_id=project_id, scan_id=scan_id, limit=limit)
        counts = {"queued": 0, "running": 0, "done": 0, "error": 0}
        for row in rows:
            status = row.get("status") or "queued"
            counts[status] = counts.get(status, 0) + 1
        return jsonify(
            ok=True,
            items=rows,
            counts=counts,
            active=counts.get("queued", 0) + counts.get("running", 0),
        )

    @app.post("/api/autonomous/pause")
    def autonomous_pause():
        with lock:
            eng = _active_auto()
        if not eng or eng.status not in ("running", "awaiting_approval", "queued"):
            return jsonify(error="No running autonomous assessment to pause."), 400
        eng.pause()
        return jsonify(ok=True, state=getattr(eng.agent_state, "value", eng.agent_state))

    @app.post("/api/autonomous/resume")
    def autonomous_resume():
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No autonomous assessment loaded."), 400
        if eng.status == "paused" or isinstance(eng, AutonomousCoordinator):
            eng.resume()
            return jsonify(ok=True, state=getattr(eng.agent_state, "value", eng.agent_state))
        return jsonify(error="Assessment is not paused."), 400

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
        return jsonify(ok=True, state=getattr(eng.agent_state, "value", eng.agent_state))

    @app.get("/api/autonomous/control/catalogue")
    def autonomous_control_catalogue():
        """Static capability + phase catalogue so the launch form can offer
        pre-run toggles even before an assessment is running."""
        return jsonify(ok=True, capabilities=capability_catalogue(), phases=phase_catalogue())

    @app.post("/api/autonomous/control")
    def autonomous_control():
        """Live operator intervention: disable/enable a capability, skip/unskip a
        phase, or skip whatever is running right now."""
        data = request.get_json(force=True, silent=True) or {}
        action = (data.get("action") or "").strip()
        name = (data.get("name") or "").strip()
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No active autonomous assessment."), 400
        if action in ("disable_cap", "enable_cap", "skip_phase", "unskip_phase") and not name:
            return jsonify(error="A capability or phase name is required."), 400
        if action == "disable_cap":
            if not eng.disable_capability(name):
                return jsonify(error=f"Unknown capability '{name}'."), 400
        elif action == "enable_cap":
            eng.enable_capability(name)
        elif action == "skip_phase":
            if not eng.skip_phase_request(name):
                return jsonify(error=f"Unknown phase '{name}'."), 400
        elif action == "unskip_phase":
            eng.unskip_phase_request(name)
        elif action == "skip_current":
            eng.skip_current_step()
        else:
            return jsonify(error=f"Unknown control action '{action}'."), 400
        return jsonify(ok=True, control=eng.controls.to_dict())

    @app.get("/api/methodology/playbooks")
    def methodology_playbooks():
        """Methodologies learned from operator-supplied write-ups."""
        return jsonify(ok=True, playbooks=writeup_learn.all_playbooks())

    @app.post("/api/methodology/learn")
    def methodology_learn():
        """Distill a reusable methodology from a pasted blog / write-up and store
        it; it is then auto-matched to future targets and fed to the agent."""
        data = request.get_json(force=True, silent=True) or {}
        text = (data.get("text") or "").strip()
        if len(text) < 80:
            return jsonify(error="Paste the write-up text (at least a paragraph) to learn from it."), 400
        source = (data.get("source") or "pasted write-up").strip()
        ai_cfg = _resolve_ai_bundle(data)
        res = writeup_learn.analyze(
            text, source=source, provider=ai_cfg["ai_provider"], model=ai_cfg["ai_model"],
            api_key=ai_cfg["ai_key"], base_url=ai_cfg["ai_base_url"], verify_tls=ai_cfg["ai_verify_tls"],
        )
        if not res.get("ok"):
            return jsonify(error=res.get("error") or "Could not learn from that write-up."), 400
        playbook = writeup_learn.add(res["playbook"])
        return jsonify(ok=True, playbook=playbook)

    @app.delete("/api/methodology/playbooks/<pid>")
    def methodology_playbook_delete(pid: str):
        return jsonify(ok=writeup_learn.remove(pid))

    @app.post("/api/autonomous/approve")
    def autonomous_approve():
        data = request.get_json(force=True, silent=True) or {}
        approved = bool(data.get("approved", True))
        with lock:
            eng = _active_auto()
        if not eng:
            return jsonify(error="No active autonomous assessment."), 400
        eng.approve(approved)
        return jsonify(ok=True, approved=approved,
                       state=getattr(eng.agent_state, "value", eng.agent_state))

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

    # Boot the durable-launch worker and return any lease-expired jobs to the
    # queue so an assessment interrupted by a crash/restart can be resumed.
    try:
        run_service.reclaim_on_start()
    except Exception:
        pass
    _ensure_worker()
