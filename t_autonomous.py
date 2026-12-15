"""Comprehensive QA tests for the Autonomous Pentester Engine (offline, isolated).

Run:  python t_autonomous.py

Exercises controlled local HTTP targets (web app, OpenAPI/REST API, SQLi, XSS,
CORS, exposed .env/source maps, LFI error indicator) and non-HTTP targets to verify:
  1. Scope enforcement & private/excluded/third-party guards
  2. Registered-tool-only executor (rejects unregistered/arbitrary commands)
  3. Execution modes (passive vs active_controlled vs advanced_authorized)
  4. Adaptive planning & decision-making (OpenAPI triggers route extraction;
     no live HTTP skips web phases)
  5. Attack-surface graph construction & deduplication (no repeated work)
  6. Evidence-driven finding lifecycle & confirmation guardrail
  7. Approval gate, pause/interrupt, and SQLite resume functionality
  8. Unavailable AI provider & Docker failure graceful degradation
  9. Flask autonomous API endpoints + PDF/HTML report generation
"""

from __future__ import annotations

import http.server
import json
import pathlib
import re
import socketserver
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse

_TMP = pathlib.Path(tempfile.mkdtemp())
from recon import appsettings, findings_store, secretbox, store  # noqa: E402

store.DB_PATH = _TMP / "auto_test.db"
secretbox._KEY_PATH = _TMP / "instance" / "secret.key"
secretbox._FERNET = None
store.init_db()
appsettings.init_db()
findings_store.init_db()

from recon import ai as ai_mod  # noqa: E402
from recon import autonomous_memory as mem_mod  # noqa: E402
from recon import tools as tools_mod  # noqa: E402
from recon.autonomous_engine import (  # noqa: E402
    AgentState,
    AutonomousEngine,
    ToolAction,
)
from recon.utils import Target  # noqa: E402


# --------------------------------------------------------------------------- #
# Controlled Local Vulnerable HTTP Target (loopback only, port 0)
# --------------------------------------------------------------------------- #
class _VulnHandler(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "text/html", extra_headers: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("X-Powered-By", "Express")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        raw = body.encode("utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/":
            self._send(
                200,
                '<html><head><title>VulnLab</title></head>'
                '<body><div data-reactroot="1">App</div>'
                '<script src="/app.js"></script>'
                '<a href="/search?q=hello">Search</a>'
                '<a href="/item?id=1">Item</a>'
                '<a href="/view?file=readme.txt">View</a>'
                '<form action="/item" method="GET"><input name="id"></form>'
                '</body></html>',
            )
            return

        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
            return

        if path == "/.env":
            self._send(200, "APP_ENV=staging\nDB_HOST=127.0.0.1\n", "text/plain")
            return

        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "info": {"title": "VulnLab API", "version": "1.2.0"},
                "paths": {
                    "/api/admin/users": {
                        "get": {
                            "summary": "List all users",
                            "security": [{"bearerAuth": []}],
                            "responses": {"200": {"description": "ok"}},
                        }
                    },
                    "/api/items": {
                        "get": {
                            "summary": "Search items",
                            "parameters": [{"name": "id", "in": "query"}],
                            "responses": {"200": {"description": "ok"}},
                        }
                    },
                },
            }
            self._send(200, json.dumps(spec), "application/json")
            return

        if path == "/api/admin/users":
            # Missing auth check! Returns 200 without auth
            self._send(200, json.dumps({"users": ["alice", "bob"]}), "application/json")
            return

        if path == "/app.js":
            self._send(
                200,
                'fetch("/api/items?id=1"); fetch("https://thirdparty-cdn.example.net/track.js");\n'
                '//# sourceMappingURL=app.js.map\n',
                "application/javascript",
            )
            return

        if path == "/app.js.map":
            self._send(200, '{"version":3,"sources":["index.js"],"mappings":"AAAA"}', "application/json")
            return

        if path == "/search":
            q = (qs.get("q") or [""])[0]
            # Unencoded reflection (XSS indicator)
            self._send(200, f"<html><body>Results for: {q}</body></html>", "text/html")
            return

        if path == "/item":
            val = (qs.get("id") or ["1"])[0]
            # Simulate SQL query error & boolean split
            q_expr = re.split(r"--\s", "id='" + val + "'")[0]
            if q_expr.count("'") % 2 == 1:
                self._send(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
                return
            if re.search(r"1\s*=\s*2|'1'\s*=\s*'2", val):
                self._send(200, "<html><body>No item found</body></html>")
                return
            self._send(200, "<html><body>" + ("Item row data. " * 60) + "</body></html>")
            return

        if path == "/view":
            fn = (qs.get("file") or ["readme.txt"])[0]
            if "../" in fn:
                self._send(500, "Warning: include(../...): failed to open stream: No such file or directory")
                return
            self._send(200, "Readme contents", "text/plain")
            return

        self._send(404, "Not found", "text/plain")


class _ReusableServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _start_vuln_server():
    srv = _ReusableServer(("127.0.0.1", 0), _VulnHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #
def test_scope_and_executor_security():
    srv, port = _start_vuln_server()
    try:
        pid = store.create_project("scope-test")["id"]
        tg = Target(raw=f"http://127.0.0.1:{port}/", value="127.0.0.1", kind="ipv4",
                    url=f"http://127.0.0.1:{port}/")
        eng = AutonomousEngine(tg, project_id=pid, profile="active_controlled",
                               allow_private=True, excluded_assets=["excluded.local"])
        # Scope checks
        assert eng.scope.is_host_in_scope("127.0.0.1")[0] is True
        assert eng.scope.is_host_in_scope("https://thirdparty-cdn.example.net/x")[0] is False
        assert eng.scope.is_host_in_scope("excluded.local")[0] is False

        # Executor MUST reject arbitrary / unregistered tool names
        try:
            eng.executor.execute(ToolAction("rm_rf_shell", {"cmd": "id"}))
            raise AssertionError("Unregistered tool should have raised PermissionError")
        except PermissionError:
            pass

        # Active controlled mode MUST refuse intrusive validation actions
        res = eng.executor.execute(ToolAction("sqli_validate", {"url": f"http://127.0.0.1:{port}/item?id=1"}))
        assert res["skipped"] is True and "advanced_authorized" in res["reason"], res
        print("scope + registered-tool-only executor + mode guards OK")
    finally:
        srv.shutdown()


def test_passive_mode_zero_target_packets():
    srv, port = _start_vuln_server()
    try:
        _VulnHandler.hits.clear()
        pid = store.create_project("passive-test")["id"]
        tg = Target(raw=f"http://127.0.0.1:{port}/", value="127.0.0.1", kind="ipv4",
                    url=f"http://127.0.0.1:{port}/")
        eng = AutonomousEngine(tg, project_id=pid, profile="passive", allow_private=True)
        eng.run()
        assert eng.status == "done"
        assert _VulnHandler.hits == [], f"Passive mode touched target: {_VulnHandler.hits}"
        print("passive mode: zero packets sent to target OK")
    finally:
        srv.shutdown()


def test_adaptive_advanced_assessment_and_validation():
    srv, port = _start_vuln_server()
    try:
        _VulnHandler.hits.clear()
        pid = store.create_project("adv-test")["id"]
        base = f"http://127.0.0.1:{port}"
        tg = Target(raw=base + "/", value="127.0.0.1", kind="ipv4", url=base + "/")

        # Simulate offline/unavailable AI provider + Docker down
        orig_running = tools_mod.container_running
        tools_mod.container_running = lambda: False
        try:
            eng = AutonomousEngine(
                tg, project_id=pid, profile="advanced_authorized",
                allow_private=True, require_approval=True,
                ports=[port], ai_provider="ollama", ai_model="nonexistent-model",
                ai_base_url="http://127.0.0.1:9",  # unreachable port -> tests graceful AI failure
            )

            # Seed discovered URLs via url_intel_active override or verify HTTP -> OpenAPI -> JS -> validation
            done = threading.Event()
            def _runner():
                eng.run()
                done.set()

            th = threading.Thread(target=_runner, daemon=True)
            th.start()

            # Wait for approval gate (discovery now includes a native crawl, so
            # allow a little more time before the gate opens).
            for _ in range(150):
                if eng.agent_state == AgentState.AWAITING_APPROVAL or done.is_set():
                    break
                time.sleep(0.1)

            if eng.agent_state == AgentState.AWAITING_APPROVAL:
                eng.approve(True)
            done.wait(timeout=30)

            assert eng.status == "done", (eng.status, eng.progress, eng.results.get("error"))

            # Verify adaptive OpenAPI discovery + route extraction + unauth admin route finding
            assert eng.results.get("openapi"), "OpenAPI spec was not automatically inspected"
            openapi_routes = eng.results["openapi"][0]["routes"]
            assert any(r["path"] == "/api/admin/users" for r in openapi_routes), openapi_routes

            # Verify attack graph has evidence-backed nodes and edges
            g = eng.graph.to_dict()
            assert g["summary"]["total_nodes"] >= 5, g["summary"]
            assert all(n.get("evidence") for n in g["nodes"])
            assert all(e.get("evidence") for e in g["edges"])

            # Verify third-party JS URL was NOT added to graph due to scope guard
            assert not any("thirdparty-cdn.example.net" in n["key"] for n in g["nodes"])

            # Verify findings include CORS, .env/source map, and OpenAPI unauth admin
            findings_list = (eng.results.get("assessment") or {}).get("findings") or []
            titles = " | ".join(f["title"] for f in findings_list)
            assert "CORS" in titles, titles
            assert "Unauthenticated access" in titles or ".env" in titles, titles

            # Verify SQLi/XSS validation works on discovered endpoints when url_intel feeds params
            # (also test direct sqli_validate + xss_validate + traversal_check on local server endpoints)
            sr = eng.executor.execute(ToolAction("sqli_validate", {
                "url": f"{base}/item?id=1",
                "results": {"params": {"endpoints": [{"url": f"{base}/item?id=1", "method": "GET", "params": ["id"]}]}},
            }))
            assert sr["ok"] and len(sr["data"]["findings"]) >= 1, sr
            assert any(f["confidence"] == "confirmed" for f in sr["data"]["findings"]), sr

            xr = eng.executor.execute(ToolAction("xss_validate", {"urls": [f"{base}/search?q=hello"]}))
            assert xr["ok"] and any(f["confidence"] == "high" for f in xr["data"]["findings"]), xr

            tr = eng.executor.execute(ToolAction("traversal_check", {"urls": [f"{base}/view?file=readme.txt"]}))
            assert tr["ok"] and len(tr["data"]["findings"]) >= 1, tr

            # Verify no duplicate execution of completed test keys
            dup = eng._run_once(f"content:{tg.value}", ToolAction("content_discovery", {"host": tg.value}))
            assert dup is None, "Completed test key should not re-execute"
            print(f"adaptive advanced assessment: {len(findings_list)} findings, SQLi/XSS/LFI/OpenAPI/CORS validated, AI/Docker fallback OK")
        finally:
            tools_mod.container_running = orig_running
    finally:
        srv.shutdown()


def test_no_http_adapts_and_skips_web_phases():
    pid = store.create_project("no-http-test")["id"]
    # Unreachable closed port -> no live HTTP
    tg = Target(raw="192.0.2.55", value="192.0.2.55", kind="ipv4")
    orig_running = tools_mod.container_running
    tools_mod.container_running = lambda: False
    try:
        eng = AutonomousEngine(tg, project_id=pid, profile="active_controlled",
                               allow_private=False, ports=[65432], timeout=0.4)
        eng.run()
        assert eng.status == "done"
        ev_msgs = " ".join(e["summary"] for e in eng.events)
        assert "No live HTTP" in ev_msgs or "no live HTTP" in ev_msgs, ev_msgs
        assert not eng.results.get("jsanalyze"), "JS analysis should not run when no HTTP exists"
        print("adaptive decision (no live HTTP): skipped web phases cleanly OK")
    finally:
        tools_mod.container_running = orig_running


def test_evidence_guardrail_and_pause_resume():
    pid = store.create_project("resume-test")["id"]
    tg = Target(raw="example.invalid", value="example.invalid", kind="domain")
    eng = AutonomousEngine(tg, project_id=pid, profile="passive")

    # Evidence guardrail: candidate with empty evidence cannot remain confirmed
    eng.memory.upsert_candidate({
        "id": "cand-empty-ev",
        "category": "Test",
        "title": "Unverified LLM guess",
        "severity": "high",
        "confidence": "confirmed",
        "state": "confirmed",
        "evidence": "",
    })
    eng._run_phase(eng.phase.EVIDENCE_VALIDATION)
    assert eng.memory.candidates["cand-empty-ev"]["state"] == "needs_manual_verification"

    # Simulate partial completion persisted to DB, then resume from SQLite
    eng.memory.completed_phases = ["scope_validation", "initial_recon", "asset_discovery"]
    eng.memory.mark_test_completed("whois:example.invalid", tool="whois_lookup", status="done")
    eng._save_state()

    resumed = AutonomousEngine.from_assessment_id(eng.assessment_id)
    assert resumed is not None
    assert "initial_recon" in resumed.memory.completed_phases
    assert resumed.memory.is_test_completed("whois:example.invalid")
    resumed.run()
    assert resumed.status == "done"
    assert len(resumed.memory.completed_phases) == 15
    print("evidence guardrail + SQLite pause/resume OK")


def test_flask_autonomous_api_and_pdf():
    import app as appmod
    app = appmod.create_app()
    c = app.test_client()
    st = c.get("/api/auth/status").get_json()
    if st["setup_required"]:
        r = c.post("/api/auth/setup", json={"username": "admin", "password": "ReconAdmin1"})
    else:
        r = c.post("/api/auth/login", json={"username": "admin", "password": "ReconAdmin1"})
    assert r.status_code == 200, r.get_json()
    csrf = r.get_json()["csrf"]
    H = {"X-CSRF-Token": csrf}

    pid = c.post("/api/projects", json={"name": "api-auto-proj"}, headers=H).get_json()["id"]
    r = c.post("/api/autonomous/start", json={
        "project_id": pid, "target": "8.8.8.8", "profile": "passive",
    }, headers=H)
    j = r.get_json()
    assert r.status_code == 200 and j["ok"], (r.status_code, j)
    sid = j["scan_id"]
    aid = j["assessment_id"]

    # Wait for passive assessment to finish
    for _ in range(60):
        st = c.get("/api/autonomous/status").get_json()
        if st.get("status") in ("done", "error", "stopped"):
            break
        time.sleep(0.1)
    assert st.get("status") == "done", st

    # Verify PDF and HTML report endpoints
    pdf_r = c.get(f"/api/scans/{sid}/report.pdf")
    assert pdf_r.status_code == 200
    assert pdf_r.data.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_r.data[-32:]
    html_r = c.get(f"/api/scans/{sid}/report.html")
    assert html_r.status_code == 200 and b"#ffffff" in html_r.data

    # Verify project autonomous list endpoint
    plist = c.get(f"/api/projects/{pid}/autonomous").get_json()
    assert any(a["id"] == aid for a in plist["assessments"])
    print("Flask autonomous API + PDF/HTML report endpoints OK")


if __name__ == "__main__":
    print("autonomous pentester QA suite:")
    test_scope_and_executor_security()
    test_passive_mode_zero_target_packets()
    test_adaptive_advanced_assessment_and_validation()
    test_no_http_adapips = test_no_http_adapts_and_skips_web_phases()
    test_evidence_guardrail_and_pause_resume()
    test_flask_autonomous_api_and_pdf()
    print("ALL PASSED")
