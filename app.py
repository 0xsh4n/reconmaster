"""Bountrex — AI-assisted autonomous web security assessment platform.

A project-based assessment platform with a web console:
  * Projects group scans (one engagement / client each), persisted in SQLite.
  * Independent workers test each authorized domain, host, or IP target.
  * Live events, Docker-backed HTTP interception and evidence-based reports.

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
from pathlib import Path

# Ensure this file's own directory (which contains the ``recon`` package) is on
# the import path, so ``python app.py`` works from any working directory. Without
# this, launching from elsewhere raises "ModuleNotFoundError: No module named
# 'recon'". Cross-platform — needed equally on Linux/Kali and Windows.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from flask import Flask, abort, g, jsonify, make_response, render_template, request, send_file

from recon import (__version__, accounts, appsettings, exports, findings_store, methodology,
                   pwhash, secretbox, store, tools)
from recon.ai import DEFAULT_PROVIDER, provider_meta
from recon.autonomous_routes import register_autonomous_routes
from recon.intercept_routes import register_intercept_routes
from recon.report import build_html_report, build_markdown_report
from recon.pdf_report import build_pdf_report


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


def create_app(port: int = 7878):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    app.config["PORT"] = int(port or 7878)
    store.init_db()
    accounts.init_db()
    appsettings.init_db()
    findings_store.init_db()
    app.secret_key = secretbox.app_secret()

    # Bring the Docker toolbox up in the background (best-effort; the app works
    # fine without it — Docker-backed modules just skip).
    threading.Thread(target=tools.ensure_up, daemon=True).start()
    # On shutdown, flush the learned methodology to disk.
    atexit.register(methodology.flush)

    state = {"engine": None, "cancel": None, "batch_running": False}
    lock = threading.RLock()

    # ----------------------------------------------------------------- auth
    COOKIE = accounts._COOKIE
    # Reachable without a session (serve the shell + the pre-auth endpoints).
    PUBLIC = {"index", "static", "auth_status", "auth_setup", "auth_login", "intercept_ingest"}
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
        return jsonify(
            version=__version__,
            providers=meta,
            env_keys=env_keys,
            stored_keys=stored_keys,
            default_provider=appsettings.get_setting("default_provider") or DEFAULT_PROVIDER,
            default_model=appsettings.get_setting("default_model") or "",
            default_rate=appsettings.get_setting("default_rate") or 2,
            default_timeout=appsettings.get_setting("default_timeout") or 8,
            me={"username": g.user["username"], "role": g.user["role"]} if g.user else None,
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

    register_autonomous_routes(app, lock, state)
    register_intercept_routes(app, state)

    # ------------------------------------------------------ assessment reports
    @app.get("/api/scans/<int:sid>")
    def get_scan(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(sc)

    @app.delete("/api/scans/<int:sid>")
    def del_scan(sid):
        return jsonify(ok=store.delete_scan(sid))

    @app.get("/api/methodology")
    def methodology_summary():
        return jsonify(methodology.recommend())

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

    @app.get("/api/scans/<int:sid>/report.md")
    def report_markdown(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = build_markdown_report(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}.md"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="text/markdown",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/findings.csv")
    def findings_csv(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = exports.findings_csv(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}_findings.csv"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="text/csv",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/findings.json")
    def findings_json(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = json.dumps(sc["results"].get("assessment") or {}, indent=2, default=str)
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}_findings.json"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/json",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/exports/manifest")
    def export_manifest(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        return jsonify(exports=exports.manifest(sc["results"]))

    @app.get("/api/scans/<int:sid>/exports.zip")
    def export_bundle(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        data = exports.bundle(sc["results"])
        name = f"bountrex_{_safe(sc['results'].get('target', 'target'))}_{sid}_exports.zip"
        return send_file(io.BytesIO(data), mimetype="application/zip",
                         as_attachment=True, download_name=name)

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
    app = create_app(port=args.port)
    print(f"\n  Bountrex v{__version__}  →  http://{args.host}:{args.port}\n")
    print("  For AUTHORIZED security testing only.\n")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
