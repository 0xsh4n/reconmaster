"""ReconMaster — AI-assisted recon platform (projects, workflows, traffic, logs).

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

from flask import Flask, abort, jsonify, render_template, request, send_file

from recon import __version__, methodology, store, tools
from recon.ai import DEFAULT_PROVIDER, PROVIDERS, provider_meta
from recon.engine import ReconEngine
from recon.report import build_html_report
from recon.traffic import TrafficRecorder
from recon.utils import parse_target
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

    # Bring the Docker toolbox up in the background (best-effort; the app works
    # fine without it — Docker-backed modules just skip).
    threading.Thread(target=tools.ensure_up, daemon=True).start()
    # On shutdown, flush the learned methodology to disk.
    atexit.register(methodology.flush)

    state = {"engine": None, "cancel": None}
    lock = threading.RLock()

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
        return jsonify(
            version=__version__,
            providers=meta,
            env_keys=env_keys,
            default_provider=DEFAULT_PROVIDER,
            **workflow_meta(),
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

        target = parse_target(data.get("target") or "")
        if not target.ok:
            return jsonify(error="; ".join(target.errors) or "Invalid target."), 400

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
        if not key and pcfg["key_env"]:
            key = os.environ.get(pcfg["key_env"], "")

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
            if eng and eng.status == "running":
                return jsonify(error="A scan is already running. Stop it first."), 409

            scan_id = store.create_scan(
                pid, target.value, target.kind, workflow,
                config={"modules": modules, "ports": ports, "ai_provider": provider,
                        "ai_model": model, "verify_ssl": verify_ssl,
                        "rate_limit": rate_limit},
            )
            cancel = threading.Event()
            engine = ReconEngine(
                target, modules=modules, workflow=workflow,
                recorder=TrafficRecorder(),
                ai_provider=provider, ai_key=key or None, ai_model=model,
                ai_base_url=base_url, ai_verify_tls=ai_verify_tls,
                verify_ssl=verify_ssl, rate_limit=rate_limit, ports=ports,
                scan_id=scan_id, project_id=pid,
            )
            state.update({"engine": engine, "cancel": cancel})
            threading.Thread(target=engine.run, kwargs={"cancel": cancel.is_set},
                             daemon=True).start()
        return jsonify(ok=True, scan_id=scan_id, project_id=pid,
                       target=target.value, kind=target.kind, warnings=target.warnings)

    @app.post("/api/stop")
    def stop():
        with lock:
            cancel, eng = state.get("cancel"), state.get("engine")
            if not eng or eng.status != "running" or cancel is None:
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

    @app.post("/api/tools/up")
    def tools_up():
        data = request.get_json(force=True, silent=True) or {}
        # build=True can take many minutes the first time (go install + templates)
        return jsonify(tools.ensure_up(build=bool(data.get("build"))))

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
        name = f"reconmaster_{_safe(sc['results'].get('target', 'target'))}_{sid}.html"
        return send_file(io.BytesIO(html_doc.encode("utf-8")), mimetype="text/html",
                         as_attachment=True, download_name=name)

    @app.get("/api/scans/<int:sid>/report.json")
    def report_json(sid):
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        body = json.dumps(sc["results"], indent=2, default=str)
        name = f"reconmaster_{_safe(sc['results'].get('target', 'target'))}_{sid}.json"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/json",
                         as_attachment=True, download_name=name)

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
        import csv as _csv

        from recon import checklist as cl_mod
        sc = store.get_scan(sid)
        if not sc:
            abort(404)
        cov = sc["results"].get("checklist") or cl_mod.coverage(sc["results"])
        buf = io.StringIO()
        w = _csv.writer(buf, lineterminator="\n")
        w.writerow(["#", "Phase", "Task", "Type", "Status", "Evidence"])
        for it in cov["items"]:
            w.writerow([it["id"], it["phase"], it["task"], it["type"], it["status"], it["evidence"]])
        tgt = _safe(sc["results"].get("target", "target"))
        return send_file(io.BytesIO(buf.getvalue().encode("utf-8")), mimetype="text/csv",
                         as_attachment=True, download_name=f"checklist_{tgt}_{sid}.csv")

    return app


def _safe(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", str(s))[:60]


def main():
    ap = argparse.ArgumentParser(description="ReconMaster recon platform")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7878)
    args = ap.parse_args()
    app = create_app()
    print(f"\n  ReconMaster v{__version__}  →  http://{args.host}:{args.port}\n")
    print("  For AUTHORIZED security testing only.\n")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
