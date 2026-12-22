"""Self-test for the greybox source-to-sink analyzer (recon.source_sink).

Fully offline/deterministic — no model, Docker, engine or network. Exercises the
Python AST taint engine (precise source->sink with a parameterized-query true
negative), route + auth-guard extraction, the missing-authorization heuristic,
the JS/PHP regex fallback, aggregation/stats, route->URL mapping, and snippet
secret redaction.

    python -m eval._sourcesink_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import source_sink as ss   # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def cats(findings):
    return {(f["category"], f["line"]) for f in findings}


# ============================================================ classify_sink
check(ss.classify_sink("os.system") == ("Command injection", 0), "os.system arg0 sink")
check(ss.classify_sink("subprocess.call")[1] == -1, "subprocess any-arg sink")
check(ss.classify_sink("cur.execute")[0] == "SQL injection", ".execute suffix sink")
check(ss.classify_sink("Model.objects.raw")[0] == "SQL injection", ".raw suffix sink")
check(ss.classify_sink("requests.get")[0] == "Server-side request forgery", "requests.get ssrf sink")
check(ss.classify_sink("print") is None, "benign call is not a sink")


# ============================================================ Python taint
PY = '''
from flask import Flask, request, redirect, render_template_string
import os, subprocess, pickle, yaml, requests
app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute("SELECT * FROM t WHERE n = '" + q + "'")

@app.route("/safe")
def safe():
    uid = request.args.get("id")
    cur.execute("SELECT * FROM t WHERE id = %s", (uid,))

@app.route("/chain")
def chain():
    a = request.args.get("x")
    b = a
    c = "ls " + b
    os.system(c)

@app.route("/tmpl")
def tmpl():
    render_template_string(request.args.get("name"))

@app.route("/deser")
def deser():
    pickle.loads(request.data)

@app.route("/yamlbad")
def yamlbad():
    yaml.load(request.args.get("y"))

@app.route("/yamlok")
def yamlok():
    yaml.load(request.args.get("y"), Loader=yaml.SafeLoader)

@app.route("/fetch")
def fetch():
    requests.get(request.args.get("url"))

@app.route("/openf")
def openf():
    open(request.args.get("path"))

@app.route("/argv")
def argv():
    subprocess.run(["ls", request.args.get("d")])

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

@app.route("/users/<int:uid>/update", methods=["POST"])
def update_user(uid):
    db.execute(f"UPDATE users SET x=1 WHERE id={uid}")

@app.route("/items", methods=["POST"])
@login_required
def create_item():
    name = request.form.get("name")
    cur.execute("INSERT INTO items VALUES ('" + name + "')")

@app.route("/login", methods=["POST"])
def login():
    pass
'''
r = ss.analyze_python("app.py", PY)
found = {f["category"] for f in r["findings"]}
lines = cats(r["findings"])

check(r["parsed"] is True, "python parsed")
# SQLi via string concat is flagged; parameterized query is NOT.
check(("SQL injection", 9) in lines, "string-built SQLi flagged")
check(not any(f["line"] == 14 for f in r["findings"]), "parameterized query NOT flagged (true negative)")
# Taint propagation through intermediate variables reaches os.system.
# The only path to a tainted os.system is a->b->c, and the clean subprocess
# arg-vector must NOT add a second command-injection finding.
cmd_findings = [f for f in r["findings"] if f["category"] == "Command injection"]
check(len(cmd_findings) == 1 and "os.system" in cmd_findings[0]["sink"],
      "taint propagates a->b->c into os.system (and clean subprocess excluded)")
check("Server-side template injection" in found, "render_template_string flagged")
# pickle + unsafe yaml are flagged; the SafeLoader call is NOT.
safeloader_line = next(i for i, l in enumerate(PY.splitlines(), 1) if "SafeLoader" in l)
check(all(f["line"] != safeloader_line for f in r["findings"]), "SafeLoader yaml.load not flagged")
check(len([f for f in r["findings"] if f["category"] == "Insecure deserialization"]) == 2,
      "exactly pickle + unsafe yaml flagged as deserialization")
check("Server-side request forgery" in found, "requests.get SSRF flagged")
check("Path traversal / file access" in found, "open() flagged")
check("Open redirect" in found, "redirect flagged")
# Safe subprocess argument vector (no shell, no string build) is NOT flagged.
check(not any(f["category"] == "Command injection" and "subprocess" in f["sink"].lower()
              for f in r["findings"]), "clean subprocess arg-vector NOT flagged (true negative)")

# -- routes + auth guards + params
routes = {rt["path"]: rt for rt in r["routes"]}
check(routes["/users/<int:uid>/update"]["params"] == ["uid"], "path param captured")
check(routes["/users/<int:uid>/update"]["method"] == "POST", "POST method captured")
check(routes["/items"]["auth"] is True and "login_required" in routes["/items"]["auth_by"],
      "auth decorator detected")
check(routes["/search"]["auth"] is False, "unguarded route marked auth=False")

# -- missing-authorization heuristic
mz = {f["line"] for f in r["findings"] if f["category"] == "Missing authorization"}
check(any(rt == "/users/<int:uid>/update" for rt in routes) and routes["/users/<int:uid>/update"]["line"] in mz,
      "state-changing unguarded route flagged as missing authz")
check(routes["/items"]["line"] not in mz, "guarded route NOT flagged for missing authz")
check(routes["/login"]["line"] not in mz, "public login route NOT flagged")
check(routes["/search"]["line"] not in mz, "GET route NOT flagged for missing authz")

# -- finding shape / grounding
sqli = [f for f in r["findings"] if f["category"] == "SQL injection"][0]
check(sqli["source"] == "source_sink" and sqli["cwe"] == "CWE-89" and sqli["wstg"] == "WSTG-INPV-05", "grounding tags")
check(sqli["location"] == f"{sqli['file']}:{sqli['line']}" and sqli["confidence"] == "static-taint", "location + confidence")
check(sqli["severity"] == "high", "sqli severity high")
cmdf = [f for f in r["findings"] if f["category"] == "Command injection"][0]
check(cmdf["severity"] == "critical", "command injection critical")


# ============================================================ direct source (non-route fn)
PY2 = '''
from flask import request
import os
def helper():
    os.system("rm " + request.args.get("f"))
'''
check(any(f["category"] == "Command injection" for f in ss.analyze_python("h.py", PY2)["findings"]),
      "direct request source in a non-route function is flagged")


# ============================================================ snippet redaction
PY3 = '''
from flask import request
import os
def h():
    password = "hunter2secret"
    os.system(request.args.get("c") + password)
'''
rf = ss.analyze_python("s.py", PY3)
check(rf["findings"], "redaction case produced a finding")
check(all("hunter2secret" not in f.get("snippet", "") for f in rf["findings"]), "secret redacted from snippet")


# ============================================================ generic (JS / PHP)
JS = ('app.get("/u", (req,res)=>{ db.query("select * from u where id="+req.query.id); });\n'
      'app.post("/r", (req,res)=>{ res.redirect(req.query.to); });\n'
      'const x = 1;\n')
rj = ss.analyze_generic("server.js", JS)
check({(x["method"], x["path"]) for x in rj["routes"]} == {("GET", "/u"), ("POST", "/r")}, "JS routes")
check(("SQL injection", 1) in cats(rj["findings"]), "JS SQLi heuristic")
check(("Open redirect", 2) in cats(rj["findings"]), "JS open-redirect heuristic")
check(all(f["confidence"] == "heuristic" and f["analysis"] == "regex" for f in rj["findings"]),
      "generic findings marked heuristic/regex")

PHP = '<?php system("ping " . $_GET["host"]); ?>\n'
check(any(f["category"] == "Command injection" for f in ss.analyze_generic("x.php", PHP)["findings"]),
      "PHP $_GET into system flagged")


# ============================================================ dispatch + skip
check(ss.analyze_file("notes.txt", "whatever")["lang"] == "skip", "non-source extension skipped")
check(ss.analyze_file("a.py", "x=1")["lang"] == "python", "py dispatched to AST")
check(ss.analyze_file("a.rb", "x=1")["lang"] == "generic", "rb dispatched to regex")


# ============================================================ aggregation + route urls
agg = ss.analyze_tree([("app.py", PY), ("server.js", JS)], base_url="https://t.test")
check(agg["stats"]["files_analyzed"] == 2, "aggregate file count")
check(agg["stats"]["routes"] >= 14, "aggregate route count")
check(agg["stats"]["unauthenticated_routes"] >= 1, "unauth routes counted")
check(agg["stats"]["by_severity"].get("critical", 0) >= 1, "severity histogram")
check("https://t.test/users/1/update" in agg["route_urls"], "path param placeholder -> concrete id in url")
check(len(agg["route_urls"]) == len(set(agg["route_urls"])), "route urls de-duplicated")

check(ss.routes_to_urls([{"path": "/a/{id}"}, {"path": "/a/{id}"}], "https://h") == ["https://h/a/1"],
      "fastapi braces -> id, deduped")

print(f"source-sink self-test PASS ({CHECKS} asserts)")
