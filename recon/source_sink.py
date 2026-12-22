"""Greybox source-to-sink static analysis.

A black-box scanner needs thousands of requests to find what one read of the
source makes obvious. When the operator has the target's code (the greybox
advantage), this module turns that code into two things a DAST engine cannot
get on its own:

* **an exact route map** — framework route tables parsed into
  ``{method, path, handler, auth-guard, params, file:line}`` records, so the
  agent tests real endpoints instead of guessing paths, and so routes with **no
  authorization guard** surface immediately;
* **source-to-sink taint findings** — request-derived data (``request.args``,
  view-function path params, ``req.query``, ``$_GET`` ...) traced into dangerous
  sinks (raw SQL, ``os.system``/``eval``/``exec``, ``render_template_string``,
  ``pickle.loads``, ``open``/``send_file``, ``redirect``, outbound ``requests``)
  — each with a **file:line pointer**, a CWE/WSTG tag, and the tainted snippet.

Python is analysed with the real **AST** (precise intra-procedural taint with a
fixed-point over assignments); JS / PHP / Ruby get a best-effort **regex** pass
(clearly marked lower confidence). Pure and stdlib-only, so the whole thing is
deterministic and unit-testable offline; the engine wraps it with a capability
that walks an authorized source directory and folds the results into a dedicated
report lane plus the dynamic attack surface.
"""

from __future__ import annotations

import ast
import re
from typing import Any
from urllib.parse import urljoin

__all__ = [
    "analyze_python", "analyze_generic", "analyze_file", "analyze_tree",
    "routes_to_urls", "classify_sink", "SOURCE_EXTS",
]

SOURCE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".rb"}

# ── vuln class → (severity, cwe, wstg) ──────────────────────────────────────
_CLASS = {
    "Command injection":          ("critical", "CWE-78",   "WSTG-INPV-12"),
    "Code injection":             ("critical", "CWE-95",   "WSTG-INPV-11"),
    "SQL injection":              ("high",     "CWE-89",   "WSTG-INPV-05"),
    "Server-side template injection": ("high", "CWE-1336", "WSTG-INPV-18"),
    "Insecure deserialization":   ("high",     "CWE-502",  "WSTG-INPV-11"),
    "Path traversal / file access": ("high",   "CWE-22",   "WSTG-ATHZ-01"),
    "Server-side request forgery": ("high",    "CWE-918",  "WSTG-INPV-19"),
    "Open redirect":              ("medium",   "CWE-601",  "WSTG-CLNT-04"),
    "Missing authorization":      ("medium",   "CWE-862",  "WSTG-ATHZ-02"),
}

_REMEDIATION = {
    "SQL injection": "Use parameterized queries / bound parameters; never build SQL with request data.",
    "Command injection": "Avoid the shell; pass argument vectors to subprocess and validate against an allow-list.",
    "Code injection": "Never eval/exec request-derived data; use a safe parser or explicit dispatch.",
    "Server-side template injection": "Render fixed templates with a context; never compile a template from user input.",
    "Insecure deserialization": "Use safe formats (JSON) or yaml.safe_load; never unpickle untrusted data.",
    "Path traversal / file access": "Resolve against a fixed base dir and reject '..'/absolute paths; use an id→path allow-list.",
    "Server-side request forgery": "Allow-list destination hosts, resolve+pin DNS, and block internal ranges and metadata IPs.",
    "Open redirect": "Redirect only to relative paths or an allow-listed host set.",
    "Missing authorization": "Add a server-side authorization check (decorator/middleware) to this route.",
}

# ── Python: request-derived taint sources ───────────────────────────────────
_REQUEST_ROOTS = {"request"}
_SOURCE_SUFFIXES = ("get_json", "get_data")           # request.get_json(), etc.
_SOURCE_ATTRS = {"args", "form", "values", "json", "data", "cookies",
                 "headers", "files", "query_string", "stream"}

_AUTH_DECORATORS = ("login_required", "requires_auth", "auth_required",
                    "jwt_required", "token_required", "permission_required",
                    "roles_required", "role_required", "admin_required",
                    "authenticated", "requires_permission", "requires_login",
                    "staff_member_required")

_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "options", "head"}

# Paths that are legitimately public → do not raise a "missing authz" flag.
_PUBLIC_PATH_RX = re.compile(
    r"(login|logout|signin|signup|register|webhook|callback|health|status|"
    r"public|docs|openapi|favicon|robots|\.well-known|oauth|sso|csrf|ping)", re.I)


# ── AST helpers ─────────────────────────────────────────────────────────────
def _dotted(node: ast.AST) -> str:
    """Best-effort dotted name for a Name/Attribute/Call func chain."""
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _root_name(node: ast.AST) -> str:
    while True:
        if isinstance(node, ast.Attribute):
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            break
    return node.id if isinstance(node, ast.Name) else ""


def _is_source_expr(node: ast.AST) -> bool:
    """True if this expression reads request-derived input directly."""
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            if _root_name(n) in _REQUEST_ROOTS and n.attr in _SOURCE_ATTRS:
                return True
        if isinstance(n, ast.Call):
            d = _dotted(n.func)
            if _root_name(n.func) in _REQUEST_ROOTS and any(d.endswith(s) for s in _SOURCE_SUFFIXES):
                return True
        if isinstance(n, ast.Subscript) and _root_name(n) in _REQUEST_ROOTS:
            return True
    return False


def _expr_is_tainted(node: ast.AST, tainted: set[str]) -> bool:
    if _is_source_expr(node):
        return True
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in tainted:
            return True
    return False


def _assigned_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: list[str] = []
        for el in target.elts:
            out += _assigned_names(el)
        return out
    return []


def _collect_tainted(func: ast.AST, seed: set[str]) -> set[str]:
    """Fixed-point intra-procedural taint over assignments inside a function."""
    tainted = set(seed)
    changed = True
    while changed:
        changed = False
        for n in ast.walk(func):
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = getattr(n, "value", None)
                if value is None:
                    continue
                if not _expr_is_tainted(value, tainted):
                    continue
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    for name in _assigned_names(t):
                        if name not in tainted:
                            tainted.add(name)
                            changed = True
    return tainted


# ── Python: sink classification ─────────────────────────────────────────────
def classify_sink(dotted: str) -> tuple[str, int] | None:
    """Map a call's dotted name to (vuln_category, taint_arg_index) or None.
    taint_arg_index is the positional arg whose tainting makes it a finding
    (-1 = any positional arg)."""
    d = dotted
    if d in ("os.system", "os.popen", "os.popen2", "commands.getoutput"):
        return ("Command injection", 0)
    if d.startswith("subprocess."):
        return ("Command injection", -1)
    if d in ("eval", "exec"):
        return ("Code injection", 0)
    if d in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads",
             "jsonpickle.decode", "dill.loads"):
        return ("Insecure deserialization", 0)
    if d in ("yaml.load",):
        return ("Insecure deserialization", 0)      # refined by SafeLoader check
    if d.endswith("render_template_string") or d in ("Template",):
        return ("Server-side template injection", 0)
    if d.endswith(".execute") or d.endswith(".executescript") or d.endswith(".executemany"):
        return ("SQL injection", 0)
    if d.endswith(".raw") or d == "text":
        return ("SQL injection", 0)
    if d == "open":
        return ("Path traversal / file access", 0)
    if d.endswith("send_file") or d.endswith("send_from_directory"):
        return ("Path traversal / file access", -1)
    if d.endswith("redirect"):
        return ("Open redirect", 0)
    if d in ("requests.get", "requests.post", "requests.put", "requests.delete",
             "requests.patch", "requests.head", "requests.request",
             "httpx.get", "httpx.post", "httpx.request",
             "urllib.request.urlopen", "urlopen"):
        return ("Server-side request forgery", 0)
    return None


def _yaml_is_safe(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg in ("Loader",):
            name = _dotted(kw.value)
            if "Safe" in name:
                return True
    return False


def _call_is_flagged(dotted: str, call: ast.Call, tainted: set[str]) -> str | None:
    """Return the vuln category if this call is a tainted sink, else None."""
    spec = classify_sink(dotted)
    if not spec:
        return None
    category, arg_idx = spec
    if dotted == "yaml.load" and _yaml_is_safe(call):
        return None
    if arg_idx == -1:
        args = list(call.args)
        # subprocess: only a real risk with shell=True OR a tainted argument.
        shelled = any(kw.arg == "shell" and _const_true(kw.value) for kw in call.keywords)
        tainted_arg = any(_expr_is_tainted(a, tainted) for a in args)
        if category == "Command injection":
            # subprocess is only a real risk with shell=True or a string-built
            # command; a tainted value inside a clean argument vector is safe.
            return category if (tainted_arg and (shelled or _has_str_build(args))) else None
        return category if tainted_arg else None
    if arg_idx >= len(call.args):
        return None
    return category if _expr_is_tainted(call.args[arg_idx], tainted) else None


def _const_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _has_str_build(args: list[ast.AST]) -> bool:
    for a in args:
        for n in ast.walk(a):
            if isinstance(n, (ast.JoinedStr, ast.BinOp)):
                return True
            if isinstance(n, ast.Call) and _dotted(n.func).endswith(".format"):
                return True
    return False


# ── Python: route extraction ────────────────────────────────────────────────
def _route_from_decorator(dec: ast.AST):
    """Return (methods, path) if the decorator is a web route, else None."""
    if not isinstance(dec, ast.Call):
        return None
    attr = dec.func.attr if isinstance(dec.func, ast.Attribute) else ""
    if not attr:
        return None
    path = ""
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        path = dec.args[0].value
    if not path:
        return None
    if attr in _HTTP_METHODS:
        return ([attr.upper()], path)
    if attr in ("route", "add_url_rule"):
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                ms = [e.value.upper() for e in kw.value.elts
                      if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                if ms:
                    methods = ms
        return (methods, path)
    return None


def _decorator_name(dec: ast.AST) -> str:
    if isinstance(dec, ast.Call):
        return _dotted(dec.func)
    return _dotted(dec)


def analyze_python(path: str, text: str) -> dict[str, Any]:
    routes: list[dict] = []
    findings: list[dict] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return {"routes": routes, "findings": findings, "lang": "python", "parsed": False}
    lines = text.splitlines()

    def _snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return _redact(lines[lineno - 1].strip())[:200]
        return ""

    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # -- routes + auth guards from decorators
        route_methods: list[str] | None = None
        route_path = ""
        auth_by = ""
        for dec in func.decorator_list:
            r = _route_from_decorator(dec)
            if r:
                route_methods, route_path = r[0], r[1]
            dn = _decorator_name(dec)
            if any(a in dn for a in _AUTH_DECORATORS):
                auth_by = dn
        params = [a.arg for a in func.args.args if a.arg not in ("self", "cls", "request")]
        if route_methods is not None:
            routes.append({
                "method": "|".join(route_methods), "methods": route_methods,
                "path": route_path, "handler": func.name, "auth": bool(auth_by),
                "auth_by": auth_by, "params": params, "file": path,
                "line": func.lineno, "framework": "python-web",
            })
            # Missing-authorization heuristic (conservative: state-changing + no guard).
            state_changing = any(m in ("POST", "PUT", "DELETE", "PATCH") for m in route_methods)
            if (not auth_by and state_changing and not _PUBLIC_PATH_RX.search(route_path)):
                findings.append(_mk_finding(
                    "Missing authorization", path, func.lineno,
                    sink=f"{'|'.join(route_methods)} {route_path}",
                    snippet=_snippet(func.lineno), route=route_path,
                    taint="state-changing route with no authorization decorator",
                    analysis="ast", confidence="heuristic",
                    title=f"State-changing route '{route_path}' has no authorization guard"))

        # -- taint source→sink inside the function body
        seed = set(params) if route_methods is not None else set()
        tainted = _collect_tainted(func, seed)
        for n in ast.walk(func):
            if not isinstance(n, ast.Call):
                continue
            dotted = _dotted(n.func)
            category = _call_is_flagged(dotted, n, tainted)
            if category:
                findings.append(_mk_finding(
                    category, path, n.lineno, sink=dotted + "(…)",
                    snippet=_snippet(n.lineno), route=route_path or None,
                    taint="request-derived data reaches this sink",
                    analysis="ast", confidence="static-taint",
                    handler=func.name))
    return {"routes": routes, "findings": _dedupe(findings), "lang": "python", "parsed": True}


# ── Generic (JS / PHP / Ruby) regex pass ────────────────────────────────────
_GENERIC_ROUTE_RX = re.compile(
    r"\b(?:app|router|r)\.(get|post|put|delete|patch|all)\s*\(\s*[`'\"]([^`'\"]+)[`'\"]", re.I)

_SRC_TOKENS = ("req.query", "req.params", "req.body", "req.cookies", "req.headers",
               "req.", "request.query", "request.body",
               "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER",
               "params[", "params.")

_GENERIC_SINKS = [
    (re.compile(r"child_process\.exec\s*\(|\bexecSync\s*\(|\bexec\s*\("), "Command injection"),
    (re.compile(r"\beval\s*\("), "Code injection"),
    (re.compile(r"\.query\s*\(|mysqli?_query\s*\(|->query\s*\("), "SQL injection"),
    (re.compile(r"res\.redirect\s*\(|header\s*\(\s*[`'\"]Location"), "Open redirect"),
    (re.compile(r"res\.sendFile\s*\(|readFile(?:Sync)?\s*\(|\binclude\s*\(|\brequire\s*\(|fopen\s*\("), "Path traversal / file access"),
    (re.compile(r"unserialize\s*\(|Marshal\.load\s*\("), "Insecure deserialization"),
    (re.compile(r"\bsystem\s*\(|\bpassthru\s*\(|\bpopen\s*\("), "Command injection"),
    (re.compile(r"axios\.|fetch\s*\(|requests?\.get\s*\(|urlopen\s*\("), "Server-side request forgery"),
]


def analyze_generic(path: str, text: str) -> dict[str, Any]:
    routes: list[dict] = []
    findings: list[dict] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for m in _GENERIC_ROUTE_RX.finditer(line):
            method = m.group(1).upper()
            routes.append({"method": "GET" if method == "ALL" else method,
                           "methods": [method], "path": m.group(2), "handler": "",
                           "auth": False, "auth_by": "", "params": [], "file": path,
                           "line": i, "framework": "js/generic"})
        has_source = any(tok in line for tok in _SRC_TOKENS)
        if not has_source:
            continue
        for rx, category in _GENERIC_SINKS:
            if rx.search(line):
                findings.append(_mk_finding(
                    category, path, i, sink=rx.pattern.split("\\")[0][:40],
                    snippet=_redact(line.strip())[:200], route=None,
                    taint="user-input token on the same line as a dangerous sink",
                    analysis="regex", confidence="heuristic"))
                break
    return {"routes": routes, "findings": _dedupe(findings), "lang": "generic", "parsed": True}


# ── dispatch + aggregation ──────────────────────────────────────────────────
def analyze_file(path: str, text: str) -> dict[str, Any]:
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if ext == ".py":
        return analyze_python(path, text)
    if ext in SOURCE_EXTS:
        return analyze_generic(path, text)
    return {"routes": [], "findings": [], "lang": "skip", "parsed": False}


def analyze_tree(files: list[tuple[str, str]], *, base_url: str = "") -> dict[str, Any]:
    routes: list[dict] = []
    findings: list[dict] = []
    files_analyzed = 0
    for path, text in files or []:
        res = analyze_file(path, text or "")
        if res.get("lang") == "skip":
            continue
        files_analyzed += 1
        routes.extend(res.get("routes") or [])
        findings.extend(res.get("findings") or [])
    findings = _dedupe(findings)
    route_urls = routes_to_urls(routes, base_url) if base_url else []
    unauth = [r for r in routes if not r.get("auth")]
    return {
        "routes": routes,
        "findings": findings,
        "route_urls": route_urls,
        "stats": {
            "files_analyzed": files_analyzed,
            "routes": len(routes),
            "unauthenticated_routes": len(unauth),
            "findings": len(findings),
            "by_severity": _by_severity(findings),
        },
    }


def routes_to_urls(routes: list[dict], base_url: str) -> list[str]:
    """Join route templates onto the live base URL (drop obvious param braces)."""
    out: list[str] = []
    seen: set[str] = set()
    for r in routes:
        p = str(r.get("path") or "")
        if not p:
            continue
        p = re.sub(r"[<{][^<>{}]*[>}]", "1", p)  # /users/<int:id> -> /users/1
        u = urljoin(base_url if base_url.endswith("/") else base_url + "/", p.lstrip("/"))
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


# ── finding construction ────────────────────────────────────────────────────
_SECRET_SNIP_RX = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|token|authorization)\s*[=:]\s*['\"][^'\"]+['\"]")


def _redact(s: str) -> str:
    return _SECRET_SNIP_RX.sub(
        lambda m: re.sub(r"['\"][^'\"]+['\"]", "'REDACTED'", m.group(0)), s)


def _mk_finding(category: str, file: str, line: int, *, sink: str, snippet: str,
                taint: str, analysis: str, confidence: str, route: str | None = None,
                handler: str = "", title: str = "") -> dict[str, Any]:
    severity, cwe, wstg = _CLASS.get(category, ("medium", "", ""))
    loc = f"{file}:{line}"
    return {
        "category": category,
        "title": (title or f"{category} via {sink} ({loc})")[:180],
        "severity": severity,
        "confidence": confidence,            # static-taint | heuristic
        "analysis": analysis,                # ast | regex
        "file": file, "line": line, "location": loc,
        "sink": sink, "handler": handler, "route": route,
        "evidence": f"{taint} at {loc}: {snippet}" if snippet else f"{taint} at {loc}",
        "snippet": snippet,
        "taint": taint,
        "cwe": cwe, "wstg": wstg,
        "description": (f"{category}: request-derived data reaches a dangerous operation at {loc}. "
                        "Static analysis — confirm dynamically against the live endpoint."
                        if analysis == "ast" else
                        f"{category}: heuristic match of user input near a dangerous sink at {loc}."),
        "remediation": _REMEDIATION.get(category, "Validate and contextually encode untrusted input."),
        "source": "source_sink",
    }


def _dedupe(findings: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple] = set()
    for f in findings:
        k = (f.get("category"), f.get("file"), f.get("line"), f.get("sink"))
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _by_severity(findings: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "medium")
        out[s] = out.get(s, 0) + 1
    return out
