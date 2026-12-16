"""Import an API spec into a seedable test surface.

Parses a user-supplied **OpenAPI/Swagger** or **Postman collection** spec into a
normalized list of endpoints (full URL, HTTP method, declared parameters, a
sensitivity hint) that seed the autonomous assessment's crawler and parameter
inventory. Supported, JSON only (no new dependency — convert YAML to JSON first):

  * OpenAPI 3.x   -- ``openapi: "3.x"`` with ``servers``
  * Swagger 2.0   -- ``swagger: "2.0"`` with ``host`` + ``basePath`` + ``schemes``
  * Postman 2.x   -- ``info.schema`` naming a collection, nested ``item`` tree

Pure and dependency-free so it is unit-testable; the caller supplies the spec
text. **Scope is not enforced here** — the assessment's ``ScopeGuard`` filters
imported endpoints to authorized hosts before anything is fetched.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

MAX_ENDPOINTS = 500
_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_SENSITIVE = ("admin", "user", "account", "token", "auth", "key", "export",
              "import", "debug", "config", "delete", "password", "secret",
              "payment", "invoice", "internal", "private")

_BRACE_VAR = re.compile(r"\{[^}/]+\}")          # OpenAPI path template {id}
_COLON_VAR = re.compile(r"/:([A-Za-z_]\w*)")     # :id style
_PM_VAR = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")  # Postman {{var}}


def _dedupe(seq: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in seq:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _loads(spec: Any) -> tuple[dict | None, str]:
    if isinstance(spec, dict):
        return spec, ""
    if not isinstance(spec, str) or not spec.strip():
        return None, "empty spec"
    text = spec.strip()
    try:
        doc = json.loads(text)
    except Exception:
        if not text.lstrip().startswith(("{", "[")):
            return None, "spec is not JSON (YAML is not supported — export/convert the spec to JSON first)"
        return None, "spec is not valid JSON"
    if not isinstance(doc, dict):
        return None, "spec must be a JSON object"
    return doc, ""


def detect_kind(doc: dict) -> str:
    if not isinstance(doc, dict):
        return ""
    if str(doc.get("openapi", "")).startswith("3"):
        return "openapi"
    if str(doc.get("swagger", "")).startswith("2"):
        return "swagger"
    schema = str((doc.get("info") or {}).get("schema") or "")
    if "getpostman.com" in schema or "collection" in schema.lower():
        return "postman"
    if "item" in doc and "info" in doc:
        return "postman"
    if "paths" in doc:
        return "openapi" if "openapi" in doc else "swagger"
    return ""


def _is_sensitive(path: str) -> bool:
    low = (path or "").lower()
    return any(word in low for word in _SENSITIVE)


def _seedable(url: str) -> str:
    """Absolute, fetchable seed URL with path templates filled by a benign '1'."""
    if not url or "://" not in url:
        return ""
    filled = _BRACE_VAR.sub("1", url)
    filled = _COLON_VAR.sub("/1", filled)
    if "{" in filled or "}" in filled:   # unresolved {{var}} / template left over
        return ""
    return filled


def _join(base: str, path: str) -> str:
    if not base:
        return ""
    return base.rstrip("/") + "/" + (path or "").lstrip("/")


# --------------------------------------------------------------------------- #
# OpenAPI 3.x
# --------------------------------------------------------------------------- #
def _oa3_base(doc: dict, base_url: str | None) -> str:
    servers = doc.get("servers") or []
    if servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url") or "")
        for name, var in (servers[0].get("variables") or {}).items():
            if isinstance(var, dict) and var.get("default") is not None:
                url = url.replace("{" + name + "}", str(var["default"]))
        if url.startswith("http"):
            return url.rstrip("/")
        if base_url and url:
            return urljoin(base_url, url).rstrip("/")
    if base_url:
        return base_url.rstrip("/")
    return ""


def _oa_params(op: dict, path_params: list) -> tuple[list[str], list[str]]:
    names: list[str] = []
    body: list[str] = []
    for p in list(path_params or []) + list(op.get("parameters") or []):
        if isinstance(p, dict) and p.get("name"):
            names.append(str(p["name"]))
            if p.get("in") == "body":  # swagger 2 body schema
                for prop in ((p.get("schema") or {}).get("properties") or {}):
                    body.append(str(prop))
    rb = op.get("requestBody")
    if isinstance(rb, dict):
        for _ct, media in (rb.get("content") or {}).items():
            for prop in (((media or {}).get("schema") or {}).get("properties") or {}):
                body.append(str(prop))
    return _dedupe(names), _dedupe(body)


def _parse_paths(doc: dict, base: str, source: str) -> list[dict]:
    endpoints: list[dict] = []
    for path, methods in list((doc.get("paths") or {}).items()):
        if not isinstance(methods, dict):
            continue
        shared = methods.get("parameters") or []
        for meth, op in methods.items():
            if meth.lower() not in _METHODS or not isinstance(op, dict):
                continue
            names, body = _oa_params(op, shared)
            url = _join(base, path)
            endpoints.append({
                "method": meth.upper(),
                "path": path,
                "url": url,
                "params": names,
                "body_params": body,
                "sensitive": _is_sensitive(path),
                "summary": str(op.get("summary") or op.get("operationId") or "")[:120],
                "source": source,
            })
    return endpoints


def _swagger2_base(doc: dict, base_url: str | None) -> str:
    host = str(doc.get("host") or "")
    base_path = str(doc.get("basePath") or "")
    if host:
        schemes = doc.get("schemes") or ["https"]
        scheme = "https" if "https" in schemes else str(schemes[0] or "https")
        return f"{scheme}://{host}{base_path}".rstrip("/")
    if base_url:
        return (base_url.rstrip("/") + base_path).rstrip("/")
    return ""


# --------------------------------------------------------------------------- #
# Postman 2.x
# --------------------------------------------------------------------------- #
def _pm_vars(doc: dict, base_url: str | None) -> dict[str, str]:
    env: dict[str, str] = {}
    for v in doc.get("variable") or []:
        if isinstance(v, dict) and v.get("key") is not None:
            env[str(v["key"])] = str(v.get("value") or "")
    if base_url:
        env.setdefault("baseUrl", base_url)
        env.setdefault("base_url", base_url)
        env.setdefault("url", base_url)
        env.setdefault("host", base_url)
    return env


def _pm_subst(text: str, env: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        return env.get(m.group(1), m.group(0))
    return _PM_VAR.sub(repl, text or "")


def _pm_url(url: Any, env: dict[str, str], base_url: str | None) -> str:
    raw = ""
    if isinstance(url, str):
        raw = url
    elif isinstance(url, dict):
        raw = str(url.get("raw") or "")
        if not raw and url.get("host"):
            host = url["host"]
            host = ".".join(host) if isinstance(host, list) else str(host)
            path = url.get("path") or []
            path = "/".join(str(p) for p in path) if isinstance(path, list) else str(path)
            raw = f"{host}/{path}"
    raw = _pm_subst(raw, env).strip()
    if raw and "://" not in raw:
        if base_url:
            raw = urljoin(base_url.rstrip("/") + "/", raw.lstrip("/"))
        elif re.match(r"^[a-z0-9.-]+\.[a-z]{2,}", raw, re.I):
            raw = "https://" + raw
    return raw


def _pm_params(req: dict, url: Any) -> tuple[list[str], list[str]]:
    names: list[str] = []
    body: list[str] = []
    if isinstance(url, dict):
        for q in url.get("query") or []:
            if isinstance(q, dict) and q.get("key"):
                names.append(str(q["key"]))
        for v in url.get("variable") or []:
            if isinstance(v, dict) and v.get("key"):
                names.append(str(v["key"]))
    b = req.get("body") or {}
    if isinstance(b, dict):
        for item in b.get("urlencoded") or []:
            if isinstance(item, dict) and item.get("key"):
                body.append(str(item["key"]))
        for item in b.get("formdata") or []:
            if isinstance(item, dict) and item.get("key"):
                body.append(str(item["key"]))
        raw = b.get("raw")
        if isinstance(raw, str) and raw.strip().startswith("{"):
            try:
                for prop in (json.loads(raw) or {}):
                    body.append(str(prop))
            except Exception:
                pass
    return _dedupe(names), _dedupe(body)


def _parse_postman(doc: dict, base_url: str | None) -> list[dict]:
    env = _pm_vars(doc, base_url)
    endpoints: list[dict] = []

    def walk(items: Any) -> None:
        if not isinstance(items, list):
            return
        for it in items:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):      # folder
                walk(it["item"])
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url = req.get("url")
            full = _pm_url(url, env, base_url)
            path = urlsplit(full).path if full else ""
            names, body = _pm_params(req, url)
            endpoints.append({
                "method": method,
                "path": path,
                "url": full,
                "params": names,
                "body_params": body,
                "sensitive": _is_sensitive(path or str(it.get("name") or "")),
                "summary": str(it.get("name") or "")[:120],
                "source": "postman",
            })

    walk(doc.get("item"))
    return endpoints


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def parse(spec: Any, *, base_url: str | None = None,
          max_endpoints: int = MAX_ENDPOINTS) -> dict[str, Any]:
    """Normalize an API spec into endpoints + seed URLs. Never raises."""
    result: dict[str, Any] = {
        "ok": False, "kind": "", "title": "", "version": "", "base": "",
        "endpoints": [], "seed_urls": [], "param_names": [], "hosts": [],
        "count": 0, "errors": [],
    }
    base_url = (base_url or "").strip() or None

    doc, err = _loads(spec)
    if err:
        result["errors"].append(err)
        return result

    kind = detect_kind(doc)
    result["kind"] = kind
    info = doc.get("info") or {}
    result["title"] = str(info.get("name") or info.get("title") or "")[:160]
    result["version"] = str(info.get("version") or doc.get("openapi") or doc.get("swagger") or "")[:40]

    try:
        if kind == "openapi":
            base = _oa3_base(doc, base_url)
            endpoints = _parse_paths(doc, base, "openapi")
        elif kind == "swagger":
            base = _swagger2_base(doc, base_url)
            endpoints = _parse_paths(doc, base, "swagger")
        elif kind == "postman":
            base = base_url or ""
            endpoints = _parse_postman(doc, base_url)
        else:
            result["errors"].append("Unrecognized spec — expected OpenAPI 3, Swagger 2, or a Postman v2 collection.")
            return result
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"parse error: {str(exc)[:160]}")
        return result

    endpoints = endpoints[:max_endpoints]
    if not endpoints:
        result["errors"].append("No endpoints found in the spec.")

    seeds: list[str] = []
    params: list[str] = []
    hosts: list[str] = []
    for ep in endpoints:
        seed = _seedable(ep.get("url") or "")
        if seed:
            seeds.append(seed)
            host = urlsplit(seed).netloc
            if host:
                hosts.append(host)
        params.extend(ep.get("params") or [])
        params.extend(ep.get("body_params") or [])

    result.update(
        ok=bool(endpoints),
        base=base,
        endpoints=endpoints,
        seed_urls=_dedupe(seeds),
        param_names=_dedupe(params),
        hosts=_dedupe(hosts),
        count=len(endpoints),
    )
    return result
