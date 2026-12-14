"""Bountrex — AI-assisted security testing platform (projects, workflows, traffic, logs).

A project-based scanner with a tabbed web console:
  * Projects group scans (one engagement / client each), persisted in SQLite.
  * Workflows switch recon modules on/off — full control over each scan.
  * Live event log + captured HTTP traffic (Burp-style history) per scan.
  * Findings, Google dorks, and a multi-provider AI analyst (DeepSeek / Ollama /
    Sandbase) with recommended next steps.

    python app.py                 # http://127.0.0.1:7878

For AUTHORIZED security testing only.
"""

from __future__ import annotations

# Trust the OS certificate store first (fixes HTTPS interception by AV or a
# corporate proxy). Must run before requests opens any TLS connection.
try:
    import truststore

    truststore.inject_into_ssl()
except Exception:  # pragma: no cover
    pass

import argparse
import atexit
import hmac
import io
import json
import os
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

# Ensure this file's own directory (which contains the ``recon`` package) is on
# the import path, so ``python app.py`` works from any working directory. Without
# this, launching from elsewhere raises "ModuleNotFoundError: No module named
# 'recon'". Cross-platform — needed equally on Linux/Kali and Windows.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from flask import Flask, abort, g, jsonify, make_response, render_template, request, send_file

from recon import (__version__, accounts, appsettings, findings_store, methodology,
                   pwhash, secretbox, store, tools)
from recon.ai import DEFAULT_PROVIDER, PROVIDERS, provider_meta
from recon.engine import ReconEngine
from recon.autonomous_routes import register_autonomous_routes
from recon import assets as assets_mod
from recon import nmap as nmap_mod
from recon import nse as nse_mod
from recon import localnet as localnet_mod
from recon import netinventory
from recon import exports
from recon.report import build_html_report, build_markdown_report
from recon.pdf_report import build_pdf_report
from recon.traffic import TrafficRecorder
from recon.utils import parse_targets
from recon.workflows import meta as workflow_meta
from recon.workflows import resolve_modules


def _load_dotenv():
    env_path = Path(__file__).with_name(".env")
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv()


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    store.init_db()
    accounts.init_db()
    appsettings.init_db()
    findings_store.init_db()
    netinventory.init_db()
    app.secret_key = secretbox.app_secret()

    # Bring the Docker toolbox up in the background (best-effort; the app works
    # fine without it — Docker-backed modules just skip).
    threading.Thread(target=tools.ensure_up, daemon=True).start()
    # On shutdown, flush the learned methodology to disk.
    atexit.register(methodology.flush)

    state = {"engine": None, "cancel": None, "batch_running": False}
    lock = threading.RLock()

    # Network (nmap) scans run on their own lightweight track, independent of the
    # recon engine: one at a time, live-visible via a ToolRunRecorder, cancellable.
    netstate = {"running": False, "cancel": None, "recorder": None,
                "result": None, "scan": None, "project_id": None}
    netlock = threading.RLock()
    _nse_cache = {}   # the installed NSE inventory rarely changes; read it once

    def _nse_inventory(refresh=False):
        if refresh or "inv" not in _nse_cache:
            _nse_cache["inv"] = nse_mod.inventory()
        return _nse_cache["inv"]

    # ----------------------------------------------------------------- auth
    COOKIE = accounts._COOKIE
    # Reachable without a session (serve the shell + the pre-auth endpoints).
    PUBLIC = {"index", "static", "auth_status", "auth_setup", "auth_login"}
    # Require role == 'admin' (credential + user management).
    ADMIN_ONLY = {"settings_integrations_set", "settings_integrations_del",
                  "settings_integrations_test", "users_list", "users_create",
                  "users_delete", "auth_events_view"}

    def _client_ip():
        fwd = (request.headers.get("X-Forwarded-For", "") or "").split(",")[0].strip()
        return fwd or request.remote_addr or ""

    def _attach_user():
        g.user = g.csrf = g.session_token = None
        raw = request.cookies.get(COOKIE)
        if not raw:
            return None
        sess = accounts.get_session(raw)
        if not sess:
            return None
        g.user, g.csrf, g.session_token = sess["user"], sess["csrf"], raw
        return sess

    def _set_cookie(resp, raw):
        resp.set_cookie(COOKIE, raw, httponly=True, samesite="Strict",
                        secure=request.is_secure,
                        max_age=accounts.SESSION_TTL_HOURS * 3600, path="/")
        return resp

    def _clear_cookie(resp):
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @app.before_request
    def _guard():
        if request.method == "OPTIONS":
            return
        _attach_user()
        ep = request.endpoint or ""
        if ep in PUBLIC:
            return
        if not g.user:
            return jsonify(error="Authentication required.", auth="required"), 401
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            tok = request.headers.get("X-CSRF-Token", "")
            if not tok or not g.csrf or not hmac.compare_digest(tok, g.csrf):
                return jsonify(error="CSRF token missing or invalid."), 403
        if ep in ADMIN_ONLY and (g.user or {}).get("role") != "admin":
            return jsonify(error="Administrator access required."), 403

    # ------------------------------------------------------------------ page
    @app.get("/")
    def index():
        return render_template("index.html", version=__version__)

    @app.get("/api/config")
    def config():
        meta = provider_meta()
        env_keys = {
            name: bool(os.environ.get(p["key_env"])) if p["key_env"] else False
            for name, p in meta.items()
        }
        stored_keys = {name: bool(appsettings.get_key(name)) for name in meta}
        wf = dict(workflow_meta())
        wf["default"] = appsettings.get_setting("default_workflow") or wf.get("default")
        return jsonify(
            version=__version__,
            providers=meta,
            env_keys=env_keys,
            stored_keys=stored_keys,
            default_provider=appsettings.get_setting("default_provider") or DEFAULT_PROVIDER,
            default_model=appsettings.get_setting("default_model") or "",
            default_rate=appsettings.get_setting("default_rate") or 2,
            nmap_profiles=nmap_mod.profile_list(),
            me={"username": g.user["username"], "role": g.user["role"]} if g.user else None,
            **wf,
        )

    # -------------------------------------------------------------- projects
    @app.get("/api/projects")
    def projects():
        return jsonify(store.list_projects())

    @app.post("/api/projects")
    def new_project():
        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify(error="Project name required."), 400
        return jsonify(store.create_project(name, data.get("notes", "")))

    @app.delete("/api/projects/<int:pid>")
    def del_project(pid):
        return jsonify(ok=store.delete_project(pid))

    @app.get("/api/projects/<int:pid>/scans")
    def project_scans(pid):
        return jsonify(store.list_scans(pid))

    # ----------------------------------------------------------------- scans
    @app.post("/api/scan")
    def scan():
        data = request.get_json(force=True, silent=True) or {}
        pid = data.get("project_id")
        if not pid or not store.get_project(pid):
            return jsonify(error="Select or create a project first."), 400

        allow_private = bool(data.get("allow_private"))
        parsed = parse_targets(data.get("target") or "", allow_private=allow_private)
        targets = parsed["targets"]
        if not targets:
            return jsonify(error="; ".join(parsed["errors"]) or "Invalid target.",
                           warnings=parsed["warnings"], skipped=parsed["skipped"]), 400

        workflow = data.get("workflow") or "full"
        modules = resolve_modules(workflow, data.get("modules"))

        provider = data.get("ai_provider") or DEFAULT_PROVIDER
        if provider not in PROVIDERS:
            provider = DEFAULT_PROVIDER
        pcfg = PROVIDERS[provider]
        model = (data.get("ai_model") or "").strip() or pcfg["default_model"]
        base_url = (data.get("ai_base_url") or "").strip() or None
        ai_verify_tls = not bool(data.get("ai_insecure"))
        key = (data.get("ai_key") or "").strip()
        if not key:
            key = appsettings.get_key(provider)          # stored (encrypted) key
        if not key and pcfg["key_env"]:
            key = os.environ.get(pcfg["key_env"], "")    # env var fallback

        ports = None
        praw = re.sub(r"[^0-9,]", "", str(data.get("ports") or ""))
        if praw:
            ports = sorted({int(p) for p in praw.split(",") if p and 0 < int(p) < 65536})

        verify_ssl = bool(data.get("verify_ssl"))
        try:
            rate_limit = int(data.get("rate_limit", 2))
        except (TypeError, ValueError):
            rate_limit = 2
        rate_limit = max(1, min(20, rate_limit))

        with lock:
            eng = state["engine"]
            if state.get("batch_running") or (eng and eng.status == "running"):
                return jsonify(error="A scan is already running. Stop it first."), 409

            cancel = threading.Event()
            engines, scan_ids = [], []
            for tg in targets:
                sid = store.create_scan(
                    pid, tg.value, tg.kind, workflow,
                    config={"modules": modules, "ports": ports, "ai_provider": provider,
                            "ai_model": model, "verify_ssl": verify_ssl,
                            "rate_limit": rate_limit,
                            "url": tg.url or None, "cidr": tg.cidr or None},
                )
                engines.append(ReconEngine(
                    tg, modules=modules, workflow=workflow,
                    recorder=TrafficRecorder(),
                    ai_provider=provider, ai_key=key or None, ai_model=model,
                    ai_base_url=base_url, ai_verify_tls=ai_verify_tls,
                    verify_ssl=verify_ssl, rate_limit=rate_limit, ports=ports,
                    scan_id=sid, project_id=pid,
                ))
                scan_ids.append(sid)

            def _run_batch(engs, cancel_evt):
                # Run each target's engine one after another so only a single
                # scan touches the network at a time; a stop cancels the rest.
                try:
                    for e in engs:
                        if cancel_evt.is_set():
                            break
                        with lock:
                            state["engine"] = e
                        e.run(cancel=cancel_evt.is_set)
                finally:
                    with lock:
                        state["batch_running"] = False

            state.update({"engine": engines[0], "cancel": cancel, "batch_running": True})
            threading.Thread(target=_run_batch, args=(engines, cancel),
                             daemon=True).start()
        return jsonify(ok=True, scan_id=scan_ids[0], scan_ids=scan_ids,
                       project_id=pid, count=len(scan_ids),
                       target=targets[0].value, kind=targets[0].kind,
                       targets=[t.value for t in targets],
                       warnings=parsed["warnings"], skipped=parsed["skipped"])

    register_autonomous_routes(app, lock, state)

    @app.post("/api/stop")
    def stop():
        with lock:
            cancel, eng = state.get("cancel"), state.get("engine")
            running = bool(eng and eng.status == "running") or state.get("batch_running")
            if not running or cancel is None:
                return jsonify(error="Nothing is running."), 400
            cancel.set()
        return jsonify(ok=True)

    @app.get("/api/status")
    def status():
        with lock:
            eng = state.get("engine")
        if not eng:
            return jsonify(status="idle", progress="Ready", steps=[], log=[],
                           results={}, traffic_count=0)
        return jsonify(eng.snapshot())

    # ------------------------------------------------------------- docker tools
    @app.get("/api/tools/status")
    def tools_status():
        return jsonify(tools.status())

    @app.get("/api/tools/health")
    def tools_health():
        resp = jsonify(tools.health())
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/api/tools/up")
    def tools_up():
        data = request.get_json(force=True, silent=True) or {}
        # build=True can take many minutes the first time (go install + templates)
        return jsonify(tools.ensure_up(build=bool(data.get("build"))))

    # --------------------------------------------------------- network scans
    @app.post("/api/network/scan")
    def network_scan():
        data = request.get_json(force=True, silent=True) or {}
        pid = data.get("project_id")
        if not pid or not store.get_project(pid):
            return jsonify(error="Select or create a project first."), 400
        target = (data.get("target") or "").strip()
        profile = (data.get("profile") or "standard").strip()
        ports = (data.get("ports") or "").strip()
        custom_args = (data.get("custom_args") or "").strip()
        allow_private = bool(data.get("allow_private"))
        skip_ping = bool(data.get("skip_ping"))
        sel = data.get("scripts") or []
        confirm_intrusive = bool(data.get("confirm_intrusive"))

        # Validate up-front so the UI gets an immediate, clear error (authorized,
        # in-scope targets only; private/internal refused unless explicitly allowed).
        if profile not in nmap_mod.PROFILES:
            return jsonify(error="Unknown scan profile."), 400
        v = nmap_mod.validate_target(target, allow_private=allow_private)
        if not v["ok"]:
            return jsonify(error="; ".join(v["errors"])), 400

        # NSE selection: allow-list against the installed inventory, and never run
        # intrusive scripts without an explicit confirmation from the operator.
        scripts_spec = ""
        if sel:
            inv = _nse_inventory()
            vs = nse_mod.validate_selection(sel, inv.get("scripts", []))
            if not vs["ok"]:
                return jsonify(error="; ".join(vs["errors"]) or "Invalid script selection."), 400
            if vs["intrusive"] and not confirm_intrusive:
                return jsonify(error="This selection includes intrusive NSE scripts. Confirm to proceed.",
                               needs_confirmation=True, intrusive_scripts=True), 400
            scripts_spec = vs["spec"]

        with netlock:
            if netstate["running"]:
                return jsonify(error="A network scan is already running. Stop it first."), 409
            cancel = threading.Event()
            recorder = tools.ToolRunRecorder()
            netstate.update(running=True, cancel=cancel, recorder=recorder, result=None,
                            project_id=pid,
                            scan={"target": v["target"], "profile": profile, "kind": v["kind"],
                                  "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})

        def _run():
            # Record the nmap command live (Exec-style) and honour the cancel flag.
            tools.set_context(recorder, cancel.is_set)
            try:
                res = nmap_mod.scan(v["target"], profile, ports=ports,
                                    allow_private=allow_private, skip_ping=skip_ping,
                                    custom_args=custom_args, scripts=scripts_spec)
                if res.get("available") and res.get("hosts"):
                    res["inventory"] = netinventory.reconcile(pid, res["hosts"], source="nmap")
                with netlock:
                    netstate["result"] = res
            except Exception as e:  # never leave the track stuck "running"
                with netlock:
                    netstate["result"] = {"error": str(e)[:300], "available": False,
                                          "hosts": [], "findings": []}
            finally:
                tools.clear_context()
                with netlock:
                    netstate["running"] = False

        threading.Thread(target=_run, daemon=True).start()
        return jsonify(ok=True, target=v["target"], profile=profile, kind=v["kind"],
                       intrusive=nmap_mod.PROFILES[profile]["intrusive"])

    @app.get("/api/network/status")
    def network_status():
        with netlock:
            rec = netstate["recorder"]
            return jsonify(running=netstate["running"], scan=netstate["scan"],
                           tool_runs=rec.export() if rec else [],
                           result=netstate["result"])

    @app.post("/api/network/stop")
    def network_stop():
        with netlock:
            if not netstate["running"] or netstate["cancel"] is None:
                return jsonify(error="No network scan is running."), 400
            netstate["cancel"].set()
        return jsonify(ok=True)

    @app.get("/api/projects/<int:pid>/network")
    def network_inventory(pid):
        return jsonify(assets=netinventory.list_for_project(pid))

    @app.get("/api/projects/<int:pid>/network.csv")
    def network_inventory_csv(pid):
        resp = make_response(netinventory.csv_for_project(pid))
        resp.headers["Content-Type"] = "text/csv; charset=utf-8"
        resp.headers["Content-Disposition"] = f'attachment; filename="network-inventory-p{pid}.csv"'
        return resp

    @app.get("/api/network/scripts")
    def network_scripts():
        # The installed NSE inventory: categories, counts, per-script safety.
        inv = _nse_inventory(refresh=request.args.get("refresh") == "1")
        return jsonify(inv)

    @app.get("/api/network/scripts/<name>")
    def network_script_help(name):
        return jsonify(nse_mod.script_help(name))

    @app.get("/api/network/localnet")
    def network_localnet():
        # Honest report of what L2/ARP discovery the toolbox container can do.
        return jsonify(localnet_mod.capabilities())

    @app.post("/api/network/arp")
    def network_arp():
        data = request.get_json(force=True, silent=True) or {}
        pid = data.get("project_id")
        if not pid or not store.get_project(pid):
            return jsonify(error="Select or create a project first."), 400
        subnet = (data.get("subnet") or "").strip()

        caps = localnet_mod.capabilities()
        if not caps["available"]:
            return jsonify(error=caps.get("error") or "Toolbox not running."), 400
        if not caps["can_arp"]:
            return jsonify(error="ARP discovery is not available (no CAP_NET_RAW).",
                           limitations=caps["limitations"]), 400

        with netlock:
            if netstate["running"]:
                return jsonify(error="A network scan is already running. Stop it first."), 409
            cancel = threading.Event()
            recorder = tools.ToolRunRecorder()
            netstate.update(running=True, cancel=cancel, recorder=recorder, result=None,
                            project_id=pid,
                            scan={"target": subnet or caps["default_scan"], "profile": "arp",
                                  "kind": "localnet",
                                  "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})

        def _run():
            tools.set_context(recorder, cancel.is_set)
            try:
                res = localnet_mod.arp_scan(subnet)
                res["mode"] = "arp"   # lets the UI route rendering
                if res.get("hosts"):
                    res["inventory"] = netinventory.reconcile(pid, res["hosts"], source="arp")
                with netlock:
                    netstate["result"] = res
            except Exception as e:
                with netlock:
                    netstate["result"] = {"error": str(e)[:300], "available": False,
                                          "hosts": [], "mode": "arp"}
            finally:
                tools.clear_context()
                with netlock:
                    netstate["running"] = False

        threading.Thread(target=_run, daemon=True).start()
        return jsonify(ok=True, scope=caps["scope"], scope_label=caps["scope_label"],
                       subnet=subnet or caps["default_scan"])

    # -------------------------------------------------------------- methodology
    @app.get("/api/methodology")
    def methodology_view():
        rec = methodology.recommend()
        rec["module_stats"] = methodology.load().get("module_stats", {})
        return jsonify(rec)

    @app.get("/api/scans/<int:sid>")
    def get_scan(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(sc)

    @app.delete("/api/scans/<int:sid>")
    def del_scan(sid):
        return jsonify(ok=store.delete_scan(sid))

    @app.get("/api/scans/<int:sid>/report.html")
    def report_html(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        html_doc = build_html_report(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}.html"
        # ?inline=1 opens it in a tab (for Print → Save as PDF); default downloads.
        inline = request.args.get("inline") == "1"
        return send_file(io.BytesIO(html_doc.encode("utf-8")), mimetype="text/html",
                         as_attachment=not inline, download_name=name)

    @app.get("/api/scans/<int:sid>/report.pdf")
    def report_pdf(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        pdf_bytes = build_pdf_report(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}.pdf"
        inline = request.args.get("inline") == "1"
        return send_file(io.BytesIO(pdf_bytes), mimetype="application/pdf",
                         as_attachment=not inline, download_name=name)

    @app.get("/api/scans/<int:sid>/report.json")
    def report_json(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = json.dumps(sc["results"], indent=2, default=str)
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}.json"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/json",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/assets")
    def assets_index(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(assets=assets_mod.asset_index(sc["results"]))

    @app.get("/api/scans/<int:sid>/asset/<path:name>")
    def asset_profile(sid, name):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(assets_mod.profile(sc["results"], name))

    @app.get("/api/scans/<int:sid>/report.md")
    def report_md(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = build_markdown_report(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}.md"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="text/markdown",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/exports")
    def exports_manifest(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(files=exports.manifest(sc["results"]))

    @app.get("/api/scans/<int:sid>/bundle.zip")
    def bundle_zip(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        data = exports.bundle(sc["results"])
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(data), mimetype="application/zip",
                         as_attachment=True, download_name=f"bountrex_{tgt}_{sid}.zip")

    @app.get("/api/scans/<int:sid>/inventory/<name>.csv")
    def inventory_csv(sid, name):
        from recon import inventory
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        csv_text = inventory.build_csv(name, sc["results"])
        if not csv_text:
            abort(404)
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(csv_text.encode("utf-8")), mimetype="text/csv",
                         as_attachment=True, download_name=f"{name}-inventory_{tgt}_{sid}.csv")

    @app.get("/api/scans/<int:sid>/checklist.csv")
    def checklist_csv(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(exports.checklist_csv(sc["results"]).encode("utf-8")),
                         mimetype="text/csv", as_attachment=True,
                         download_name=f"checklist_{tgt}_{sid}.csv")

    @app.get("/api/scans/<int:sid>/findings.csv")
    def findings_csv(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(exports.findings_csv(sc["results"]).encode("utf-8")),
                         mimetype="text/csv", as_attachment=True,
                         download_name=f"vulnerabilities_{tgt}_{sid}.csv")

    @app.get("/api/scans/<int:sid>/findings.json")
    def findings_json(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = json.dumps(sc["results"].get("assessment") or {}, indent=2, default=str)
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/json",
                         as_attachment=True, download_name=f"findings_{tgt}_{sid}.json")

    # ------------------------------------------------------------------ auth
    def _safe_user(u):
        return {"id": u["id"], "username": u["username"], "role": u["role"]}

    @app.get("/api/auth/status")
    def auth_status():
        out = {"setup_required": accounts.user_count() == 0, "authenticated": bool(g.user)}
        if g.user:
            out["user"] = _safe_user(g.user)
            out["csrf"] = g.csrf
        return jsonify(out)

    @app.post("/api/auth/setup")
    def auth_setup():
        if accounts.user_count() > 0:
            return jsonify(error="Setup already completed."), 409
        data = request.get_json(force=True, silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        if not username:
            return jsonify(error="Username required."), 400
        issues = pwhash.strength_issues(password)
        if issues:
            return jsonify(error="Password needs " + ", ".join(issues) + "."), 400
        try:
            user = accounts.create_user(username, password, role="admin")
        except ValueError as e:
            return jsonify(error=str(e)), 400
        accounts.log_event("setup", username=username, user_id=user["id"], ip=_client_ip())
        raw, csrf = accounts.create_session(user["id"], _client_ip(),
                                            request.headers.get("User-Agent", ""))
        return _set_cookie(make_response(jsonify(ok=True, user=_safe_user(user), csrf=csrf)), raw)

    @app.post("/api/auth/login")
    def auth_login():
        data = request.get_json(force=True, silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        locked, retry = accounts.is_locked(username)
        if locked:
            accounts.log_event("login_locked", username=username, ip=_client_ip())
            return jsonify(error=f"Too many attempts. Try again in {retry}s."), 429
        user = accounts.verify_login(username, password)
        if not user:
            accounts.register_failure(username)
            accounts.log_event("login_fail", username=username, ip=_client_ip())
            return jsonify(error="Invalid username or password."), 401
        accounts.clear_failures(username)
        accounts.log_event("login_ok", username=username, user_id=user["id"], ip=_client_ip())
        raw, csrf = accounts.create_session(user["id"], _client_ip(),
                                            request.headers.get("User-Agent", ""))
        return _set_cookie(make_response(jsonify(ok=True, user=_safe_user(user), csrf=csrf)), raw)

    @app.post("/api/auth/logout")
    def auth_logout():
        accounts.revoke_session(g.session_token)
        accounts.log_event("logout", username=g.user["username"], user_id=g.user["id"], ip=_client_ip())
        return _clear_cookie(make_response(jsonify(ok=True)))

    @app.post("/api/auth/logout-others")
    def auth_logout_others():
        return jsonify(ok=True, revoked=accounts.revoke_others(g.user["id"], g.session_token))

    @app.get("/api/auth/sessions")
    def auth_sessions():
        return jsonify(accounts.list_sessions(g.user["id"], g.session_token))

    @app.post("/api/auth/change-password")
    def auth_change_password():
        data = request.get_json(force=True, silent=True) or {}
        if not accounts.verify_login(g.user["username"], data.get("current") or ""):
            return jsonify(error="Current password is incorrect."), 403
        issues = pwhash.strength_issues(data.get("new") or "")
        if issues:
            return jsonify(error="New password needs " + ", ".join(issues) + "."), 400
        accounts.set_password(g.user["id"], data.get("new"))
        accounts.revoke_others(g.user["id"], g.session_token)
        accounts.log_event("pw_change", username=g.user["username"], user_id=g.user["id"], ip=_client_ip())
        return jsonify(ok=True)

    @app.get("/api/auth/events")
    def auth_events_view():
        return jsonify(accounts.recent_events(150))

    # -------------------------------------------------------------- settings
    @app.get("/api/settings")
    def settings_get():
        return jsonify(settings=appsettings.get_all_settings(),
                       integrations=appsettings.list_integrations(),
                       is_admin=(g.user["role"] == "admin"),
                       themes=["light", "dark", "backtrack"])

    @app.post("/api/settings")
    def settings_set():
        data = request.get_json(force=True, silent=True) or {}
        appsettings.set_settings(data.get("settings") or data)
        return jsonify(ok=True, settings=appsettings.get_all_settings())

    @app.post("/api/integrations/<name>")
    def settings_integrations_set(name):
        data = request.get_json(force=True, silent=True) or {}
        try:
            appsettings.set_integration(name, key=data.get("key"), secret=data.get("secret"),
                                        base_url=data.get("base_url"), enabled=data.get("enabled"))
        except ValueError as e:
            return jsonify(error=str(e)), 400
        accounts.log_event("integration_set", username=g.user["username"], user_id=g.user["id"],
                           ip=_client_ip(), detail=name)
        return jsonify(ok=True, integrations=appsettings.list_integrations())

    @app.delete("/api/integrations/<name>")
    def settings_integrations_del(name):
        ok = appsettings.delete_integration(name)
        return jsonify(ok=ok, integrations=appsettings.list_integrations())

    @app.post("/api/integrations/<name>/test")
    def settings_integrations_test(name):
        return jsonify(appsettings.test_integration(name))

    # -------------------------------------------------- user management (admin)
    @app.get("/api/users")
    def users_list():
        return jsonify(accounts.list_users())

    @app.post("/api/users")
    def users_create():
        data = request.get_json(force=True, silent=True) or {}
        issues = pwhash.strength_issues(data.get("password") or "")
        if issues:
            return jsonify(error="Password needs " + ", ".join(issues) + "."), 400
        try:
            user = accounts.create_user((data.get("username") or "").strip(),
                                        data.get("password") or "", data.get("role") or "user")
        except ValueError as e:
            return jsonify(error=str(e)), 400
        accounts.log_event("user_create", username=g.user["username"], user_id=g.user["id"],
                           ip=_client_ip(), detail=f"{user['username']}/{user['role']}")
        return jsonify(ok=True, user=user)

    @app.delete("/api/users/<int:uid>")
    def users_delete(uid):
        if uid == g.user["id"]:
            return jsonify(error="You cannot delete your own account."), 400
        target = accounts.get_user_by_id(uid)
        if target and target["role"] == "admin":
            admins = [u for u in accounts.list_users() if u["role"] == "admin" and not u["disabled"]]
            if len(admins) <= 1:
                return jsonify(error="Cannot delete the last administrator."), 400
        ok = accounts.delete_user(uid)
        accounts.log_event("user_delete", username=g.user["username"], user_id=g.user["id"],
                           ip=_client_ip(), detail=str(uid))
        return jsonify(ok=ok)

    return app


def _safe(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", str(s))[:60]


def main():
    ap = argparse.ArgumentParser(description="Bountrex autonomous security testing platform")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7878)
    args = ap.parse_args()
    app = create_app()
    print(f"\n  Bountrex v{__version__}  →  http://{args.host}:{args.port}\n")
    print("  For AUTHORIZED security testing only.\n")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
