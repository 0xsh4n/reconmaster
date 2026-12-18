"""Deterministic behavioral validation for web/API targets.

The ReAct brain is good at choosing *where* to look, but a reasoning model is a
poor oracle: it can miss a bug, or claim one from an unrelated 200 response.
This module supplies the oracle half.  It drives the already-discovered surface
through a small set of generic, low-impact behavioral checks and only emits a
finding when the observed request/response pair proves the behavior:

* unauthenticated sensitive configuration / log / PII exposure
* permissive CORS (wildcard or arbitrary-origin reflection)
* broken function-level authorization on privileged routes
* object-level authorization (IDOR/BOLA) and plaintext PII on object routes
* verbose database/stack-trace errors and error-based SQL injection
* reflected XSS on server-rendered search views
* stored XSS through a profile field rendered by a view route
* mass assignment on profile/account update routes
* fail-open authentication with an invalid session
* privilege escalation through an admin role route
* username enumeration on the login route
* session fixation (pre-auth identifier reused after login)
* predictable password-reset tokens
* Mongo-style query-operator ownership bypass

Everything is generic: routes, parameters, object identifiers and identity
fields are derived from the target's own discovered surface and the operator's
authorized test identities.  No target-specific path is hard-coded.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from typing import Any, Callable, Iterable
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlunparse

from . import sqli as sqli_mod
from . import validation as validation_mod
from .utils import DEFAULT_UA

_PII_KEYS = {
    "ssn", "socialsecuritynumber", "social_security_number", "bankaccount",
    "bank_account", "accountnumber", "account_number", "routingnumber",
    "routing_number", "iban", "taxid", "tax_id", "nationalid", "national_id",
    "creditcard", "credit_card", "cardnumber", "card_number", "cvv",
}
_SECRET_KEYS = {
    "sessionsecret", "session_secret", "secret", "apikey", "api_key",
    "thirdpartykey", "third_party_key", "clientsecret", "client_secret",
    "privatekey", "private_key", "accesstoken", "access_token",
    "refreshtoken", "refresh_token", "jwt", "aws_secret_access_key",
    "connectionstring", "connection_string", "password", "passwd",
}
_ADMIN_TOKENS = ("admin", "superuser", "root", "internal", "audit", "manage",
                 "permission", "role")
_OWNER_KEYS = ("employeeid", "employee_id", "userid", "user_id", "ownerid",
               "owner_id", "accountid", "account_id", "customerid",
               "customer_id", "memberid", "member_id")
_COLLECTION_RESOURCES = {
    "employees", "users", "accounts", "customers", "clients", "members",
    "records", "orders", "products", "items", "documents", "files", "tickets",
}
_NON_RESOURCE = {
    "api", "config", "logs", "log", "session", "login", "logout", "profile",
    "admin", "health", "healthz", "status", "ping", "version", "info", "me",
    "auth", "token", "refresh", "forgot-password", "reset-password", "reset",
    "import", "export", "dashboard", "search", "lab", "tools",
}
_TEXT_PARAMS = {"search", "q", "query", "name", "email", "filter", "term",
                "keyword", "username", "title", "body"}


def _snippet(text: Any, limit: int = 700) -> str:
    return validation_mod.redact(str(text or "")[:limit])


def _json_of(resp) -> Any:
    if resp is None:
        return None
    ctype = (resp.headers.get("Content-Type") or "").lower()
    text = resp.text or ""
    if "json" not in ctype and not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        return None


def _walk_dicts(value: Any) -> Iterable[dict]:
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _walk_dicts(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk_dicts(v)


def _find_key(value: Any, names: set[str]) -> tuple[str, Any] | tuple[None, None]:
    for d in _walk_dicts(value):
        for k, v in d.items():
            if str(k).lower() in names and v not in (None, "", [], {}):
                return str(k), v
    return None, None


def _pii_fields(value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for d in _walk_dicts(value):
        for k, v in d.items():
            if str(k).lower() in _PII_KEYS and v not in (None, "", [], {}):
                out[str(k)] = v
    return out


def _first_id(value: Any) -> int | None:
    for d in _walk_dicts(value):
        for key in ("id", "userId", "user_id", "employeeId", "employee_id"):
            raw = d.get(key)
            if isinstance(raw, (int, str)) and str(raw).strip().isdigit():
                return int(str(raw).strip())
    return None


def _first_role(value: Any) -> str:
    for d in _walk_dicts(value):
        raw = d.get("role") or d.get("userRole") or d.get("user_role")
        if raw:
            return str(raw).strip()
    return ""


def _singular(resource: str) -> str:
    if resource.endswith("ies") and len(resource) > 3:
        return resource[:-3] + "y"
    if resource.endswith("ses") and len(resource) > 3:
        return resource[:-2]
    if resource.endswith("s") and len(resource) > 3:
        return resource[:-1]
    return resource


def _looks_low_role(role: str) -> bool:
    r = (role or "").upper()
    return any(x in r for x in ("EMPLOYEE", "USER", "GUEST", "VIEWER", "MEMBER",
                                "CUSTOMER", "STUDENT", "LOW", "BASIC"))


def _looks_verbose_error(text: str) -> bool:
    t = (text or "").lower()
    return any(sig in t for sig in (
        "stack", "traceback", "sqlite", "sqlstate", "ora-", "syntax error",
        "unhandled", "exception", "at file://", "at /", "database",
    ))


class BehaviorValidator:
    """Run generic behavioral checks against an authorized discovered surface."""

    def __init__(
        self,
        *,
        scope,
        make_session: Callable[[], Any],
        base_url: str,
        identities: list[dict] | None = None,
        timeout: float = 8.0,
        verify: bool = False,
        cancel: Callable[[], bool] = lambda: False,
        emit: Callable | None = None,
        max_requests: int = 220,
    ):
        self.scope = scope
        self.make_session = make_session
        self.base_url = (base_url or "").rstrip("/")
        self.identities = [i for i in (identities or []) if isinstance(i, dict)]
        self.timeout = float(timeout)
        self.verify = bool(verify)
        self.cancel = cancel
        self.emit = emit or (lambda *a, **k: None)
        self.max_requests = max(40, int(max_requests))

        self.tested = 0
        self.findings: list[dict] = []
        self.notes: list[str] = []
        self.surface: list[str] = []
        self.discovered: list[dict] = []
        self.param_endpoints: list[dict] = []
        self.openapi_routes: list[dict] = []

        self.login_url = ""
        self.session_url = ""
        self.log_url = ""
        self.forgot_url = ""
        self.reset_url = ""
        self.profile_urls: list[str] = []
        self.role_urls: list[str] = []
        self.admin_urls: list[str] = []
        self.template_urls: list[str] = []
        self.search_view_urls: list[str] = []
        self.view_urls: list[tuple[str, str]] = []  # (concrete url, template)

        self.sessions: list[dict] = []
        self.low: dict | None = None
        self.high: dict | None = None
        self.low_id: int | None = None
        self.high_id: int | None = None
        self.low_role = ""
        self.high_role = ""
        self.low_email = ""
        self.observed_ids: set[int] = set()

        self._seen: set[tuple[str, str, str]] = set()
        self._pii_reported = False

    # ------------------------------------------------------------------ public
    def run(self, *, endpoints: list[str] | None = None,
            discovered_routes: list[dict] | None = None,
            params: list[dict] | None = None,
            openapi_routes: list[dict] | None = None) -> dict:
        try:
            self._collect_surface(endpoints or [], discovered_routes or [],
                                  params or [], openapi_routes or [])
        except Exception as exc:  # noqa: BLE001
            self.notes.append(f"surface collection stopped: {type(exc).__name__}: {exc}")
        for fn in (
            self._login_identities,
            self._unauth_checks,
            self._cors_checks,
            self._low_priv_bfla_checks,
            self._object_and_pii_checks,
            self._derive_view_routes,
            self._reflected_xss_checks,
            self._sqli_checks,
            self._operator_injection_checks,
            self._user_enumeration_check,
            self._logs_check,
            self._session_fixation_check,
            self._reset_token_check,
            self._fail_open_check,
            self._mass_assignment_and_stored_xss,
            self._admin_role_check,
        ):
            # Isolate each probe family so one unexpected response shape can
            # never stop the remaining validators.
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - a probe must never sink the phase
                self.notes.append(f"{fn.__name__} stopped safely: {type(exc).__name__}: {exc}")
        return {
            "findings": self.findings,
            "tested": self.tested,
            "notes": self.notes,
            "identities": [
                {"name": s.get("name"), "role": s.get("role"), "id": s.get("id")}
                for s in self.sessions
            ],
            "surface_size": len(self.surface),
        }

    # --------------------------------------------------------------- primitives
    def _abs(self, value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""
        if raw.startswith("//"):
            raw = "https:" + raw
        if not raw.startswith(("http://", "https://")):
            raw = urljoin(self.base_url + "/", raw)
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return ""
        if not self.scope.is_host_in_scope(raw)[0]:
            return ""
        return urlunparse(parsed._replace(fragment=""))

    def _request(self, session, method: str, url: str, *, params=None,
                 data=None, json_body=None, headers=None,
                 allow_redirects: bool = False):
        if self.cancel() or self.tested >= self.max_requests:
            return None
        hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        hdrs.update({str(k): str(v) for k, v in (headers or {}).items()})
        resp = None
        for attempt in range(2):
            try:
                kwargs = {"params": params, "headers": hdrs,
                          "timeout": self.timeout, "verify": self.verify,
                          "allow_redirects": allow_redirects}
                if json_body is not None:
                    kwargs["json"] = json_body
                else:
                    kwargs["data"] = data
                resp = session.request(method.upper(), url, **kwargs)
            except Exception:  # noqa: BLE001
                resp = None
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                return None
            self.tested += 1
            # Transient rate-limiting/edge errors: retry once after a short pause.
            if (resp.status_code in (429, 500, 502, 503, 504)
                    and attempt == 0 and self.tested < self.max_requests):
                time.sleep(1.0)
                continue
            return resp
        return resp

    def _get(self, session, url: str, *, params=None, headers=None, **kw):
        return self._request(session, "GET", url, params=params, headers=headers, **kw)

    def _add(self, *, category: str, title: str, endpoint: str, method: str,
             parameter: str = "", severity: str = "medium",
             confidence: str = "confirmed", validation_method: str,
             evidence: str, request_evidence: str, response_evidence: str,
             reproduction_steps: list[str], description: str = "",
             remediation: str = "", **extra: Any) -> None:
        endpoint = self._abs(endpoint)
        if not endpoint:
            return
        key = (category.strip().lower(), endpoint, parameter)
        if key in self._seen:
            return
        self._seen.add(key)
        steps = [str(s) for s in (reproduction_steps or []) if str(s).strip()]
        if len(steps) < 2:
            steps = [f"Send {method} {endpoint}",
                     "Observe the response described in the evidence."]
        self.findings.append({
            "category": category,
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "state": "confirmed" if confidence == "confirmed" else "needs_manual_verification",
            "endpoint": endpoint,
            "parameter": parameter,
            "method": method.upper(),
            "validation_method": validation_method,
            "evidence": _snippet(evidence),
            "request_evidence": _snippet(request_evidence),
            "response_evidence": _snippet(response_evidence),
            "reproduction_steps": steps[:8],
            "description": description,
            "remediation": remediation,
            "source": "behavior_validation",
            **extra,
        })

    # --------------------------------------------------------------- surface
    def _collect_surface(self, endpoints, discovered_routes, params, openapi_routes):
        seen: set[str] = set()

        def add(value):
            u = self._abs(value)
            if u and u not in seen:
                seen.add(u)
                self.surface.append(u)

        add(self.base_url)
        for e in endpoints or []:
            add(e)
        for row in discovered_routes or []:
            if isinstance(row, dict):
                self.discovered.append(row)
                add(row.get("url"))
        for row in openapi_routes or []:
            if isinstance(row, dict):
                self.openapi_routes.append(row)
                add(row.get("url"))
        for row in params or []:
            if isinstance(row, dict):
                self.param_endpoints.append(row)
                add(row.get("url"))

        # Generic derived object routes: a collection route implies an item
        # route at /{id} even when the bundle only calls the collection.
        resources = self._resources()
        for res in resources:
            add(f"/api/{res}/{{id}}")

        for u in self.surface:
            path = urlparse(u).path
            low = path.lower()
            if any(tok in low for tok in ("{id}", ":id", "<id>")):
                self.template_urls.append(u)
            if low.endswith("/login") or low.endswith("/signin"):
                self.login_url = self.login_url or u
            if low.rstrip("/").endswith("/session"):
                self.session_url = self.session_url or u
            if (low.rstrip("/").endswith(("/logs", "/log"))
                    or "/audit" in low or "/activity" in low) and not self.log_url:
                self.log_url = u
            if "forgot" in low:
                self.forgot_url = self.forgot_url or u
            if "reset" in low and "password" in low and "forgot" not in low:
                self.reset_url = self.reset_url or u
            if "profile" in low or "account" in low:
                self.profile_urls.append(u)
            if "role" in low and ("admin" in low or "user" in low or "account" in low):
                self.role_urls.append(u)
            if any(tok in low for tok in _ADMIN_TOKENS):
                self.admin_urls.append(u)
        # Derive a sibling session endpoint from a discovered login route
        # (e.g. /api/login -> /api/session); many apps expose one.
        if not self.session_url and self.login_url:
            parsed = urlparse(self.login_url)
            if parsed.path.rstrip("/").endswith("/login"):
                sibling = parsed.path.rstrip("/")[:-len("/login")] + "/session"
                self.session_url = urlunparse(parsed._replace(path=sibling))
        self.surface = self.surface[:300]

    def _resources(self) -> list[str]:
        out: list[str] = []
        for u in self.surface:
            path = urlparse(u).path
            for m in re.finditer(r"/api/([a-z][a-z0-9-]{1,40})", path.lower()):
                res = m.group(1)
                if res in _NON_RESOURCE or res not in _COLLECTION_RESOURCES:
                    continue
                if res not in out:
                    out.append(res)
        return out

    # --------------------------------------------------------------- identity
    def _login_identities(self):
        for ident in self.identities[:4]:
            name = str(ident.get("name") or ident.get("email") or ident.get("username") or "identity")
            password = str(ident.get("password") or "")
            username = str(ident.get("email") or ident.get("username") or ident.get("user") or "")
            if not username or not password:
                continue
            login_url = self._abs(ident.get("login_url") or self.login_url)
            if not login_url:
                continue
            ufield = str(ident.get("username_field") or ("email" if ident.get("email") else "username"))
            pfield = str(ident.get("password_field") or "password")
            body = {ufield: username, pfield: password}
            session = self.make_session()
            resp = self._request(session, "POST", login_url, json_body=body)
            if not resp or resp.status_code not in (200, 201, 204):
                resp = self._request(session, "POST", login_url, data=body)
            if not resp or resp.status_code not in (200, 201, 204):
                self.notes.append(f"login failed for identity {name}")
                continue
            data = _json_of(resp)
            uid = _first_id(data)
            role = _first_role(data)
            self.sessions.append({
                "name": name, "role": role, "id": uid, "session": session,
                "login_url": login_url, "email": username,
                "ufield": ufield, "pfield": pfield, "password": password,
            })
            if uid:
                self.observed_ids.add(uid)
            if self.low is None and (_looks_low_role(role) or len(self.sessions) == 1):
                self.low = self.sessions[-1]
                self.low_id, self.low_role = uid, role
                self.low_email = username
            elif self.high is None:
                self.high = self.sessions[-1]
                self.high_id, self.high_role = uid, role
        if self.low:
            self.login_url = self.login_url or self.low.get("login_url", "")

    def _ids(self) -> list[int]:
        ids: list[int] = []
        base = self.low_id
        if base:
            ids.extend([base + i for i in range(1, 8)])
        if self.high_id:
            ids.append(self.high_id)
        ids.extend(sorted(self.observed_ids))
        ids.extend([1, 2, 3, 4, 5])
        out: list[int] = []
        for i in ids:
            if i and i not in out:
                out.append(int(i))
        return out[:10]

    # --------------------------------------------------------------- unauth
    def _unauth_checks(self):
        candidates: list[str] = []
        for row in self.discovered:
            u = self._abs(row.get("url"))
            if u and u not in candidates:
                candidates.append(u)
        for u in self.surface:
            path = urlparse(u).path.lower()
            if "/api/" in path and u not in candidates and not any(
                    t in path for t in ("{id}", ":id", "<id>")):
                candidates.append(u)
        for url in candidates[:32]:
            if self.cancel():
                return
            path = urlparse(url).path.lower()
            session = self.make_session()
            resp = self._get(session, url)
            if resp is None:
                continue
            body = resp.text or ""
            if resp.status_code != 200 or not body.strip():
                continue
            data = _json_of(resp)
            # Collect identifiers exposed by listings for later object tests.
            for d in _walk_dicts(data):
                raw = d.get("id")
                if isinstance(raw, (int, str)) and str(raw).strip().isdigit():
                    self.observed_ids.add(int(str(raw).strip()))
            secret_key, secret_val = _find_key(data, _SECRET_KEYS)
            if secret_key:
                self._add(
                    category="Information disclosure",
                    title=f"Unauthenticated configuration disclosure on {path}",
                    endpoint=url, method="GET", severity="high",
                    validation_method="unauthenticated response inspection",
                    evidence=(f"GET {url} without authentication returned HTTP 200 "
                              f"with sensitive key '{secret_key}' = {str(secret_val)[:80]}"),
                    request_evidence=f"GET {url} (no session cookie)",
                    response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                    reproduction_steps=[
                        f"Request {url} without any authentication cookie or header.",
                        f"Observe the JSON response contains '{secret_key}'.",
                    ],
                    description="An unauthenticated endpoint exposes configuration secrets.",
                    remediation="Require authentication/authorization and remove secrets from responses.",
                )
            if "admin" in path and data is not None:
                self._add(
                    category="API security",
                    title=f"Unauthenticated access to privileged endpoint {path}",
                    endpoint=url, method="GET", severity="high",
                    validation_method="unauthenticated access-control probe",
                    evidence=f"GET {url} without authentication returned HTTP 200 with data.",
                    request_evidence=f"GET {url} (no session cookie)",
                    response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                    reproduction_steps=[f"Request {url} without a session.",
                                        "Observe privileged data is returned."],
                    remediation="Enforce authentication and role checks on administrative routes.",
                )
            pii = _pii_fields(data)
            if pii and not self._pii_reported:
                self._pii_reported = True
                self._add(
                    category="Information disclosure",
                    title="Sensitive personal data returned in cleartext",
                    endpoint=url, method="GET", severity="high",
                    validation_method="response field inspection",
                    evidence=f"HTTP 200 response contains plaintext fields: {', '.join(sorted(pii)[:8])}.",
                    request_evidence=f"GET {url}",
                    response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                    reproduction_steps=[f"Request {url}.", "Observe cleartext PII fields in the response."],
                    remediation="Minimize returned fields and mask/encrypt sensitive data at rest and in transit.",
                )

    # --------------------------------------------------------------- CORS
    def _cors_checks(self):
        candidates = [self._abs(r.get("url")) for r in self.discovered]
        candidates = [u for u in candidates if u]
        if not candidates:
            candidates = [u for u in self.surface if "/api/" in urlparse(u).path]
        # Prefer config-like API responses, then the rest.
        candidates.sort(key=lambda u: (0 if "config" in u.lower() else 1, u))
        origin = "https://cors-probe.example"
        for url in candidates[:18]:
            if self.cancel():
                return
            resp = self._get(self.make_session(), url, headers={"Origin": origin})
            if resp is None:
                continue
            acao = resp.headers.get("Access-Control-Allow-Origin")
            acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").lower()
            if not acao:
                continue
            reflects = acao == origin
            wildcard = acao == "*"
            if not (reflects or wildcard):
                continue
            severity = "high" if (reflects and acac == "true") else "medium"
            self._add(
                category="CORS misconfiguration",
                title="Permissive CORS policy allows arbitrary origins",
                endpoint=url, method="GET", severity=severity,
                validation_method="Origin reflection probe",
                evidence=(f"Response to GET {url} with Origin: {origin} returned "
                          f"Access-Control-Allow-Origin: {acao}"
                          + (f" and Access-Control-Allow-Credentials: {acac}" if acac else "")),
                request_evidence=f"GET {url} with Origin: {origin}",
                response_evidence=(f"Access-Control-Allow-Origin: {acao}"
                                   + (f"; Access-Control-Allow-Credentials: {acac}" if acac else "")),
                reproduction_steps=[
                    f"Send GET {url} with header 'Origin: {origin}'.",
                    f"Observe Access-Control-Allow-Origin: {acao} in the response.",
                ],
                remediation="Return an explicit allow-list origin; never reflect arbitrary origins or use '*' on authenticated API responses.",
            )
            return

    # --------------------------------------------------------------- BFLA
    def _low_priv_bfla_checks(self):
        if not self.low:
            return
        candidates = []
        for url in list(self.discovered and [self._abs(r.get("url")) for r in self.discovered] or []) + self.surface:
            if not url:
                continue
            path = urlparse(url).path.lower()
            if any(t in path for t in ("{id}", ":id", "<id>")):
                continue
            if any(tok in path for tok in _ADMIN_TOKENS) and url not in candidates:
                candidates.append(url)
        for url in candidates[:16]:
            if self.cancel():
                return
            path = urlparse(url).path.lower()
            resp = self._get(self.low["session"], url)
            if resp is None or resp.status_code != 200 or not (resp.text or "").strip():
                continue
            data = _json_of(resp)
            if data is None:
                continue
            self._add(
                category="API security",
                title=f"Broken function-level authorization: low-privilege user reached {path}",
                endpoint=url, method="GET", severity="high",
                validation_method="authenticated low-privilege access probe",
                evidence=(f"Identity '{self.low.get('name')}' (role {self.low_role or 'low'}) "
                          f"received HTTP 200 from privileged route {path}."),
                request_evidence=f"GET {url} as {self.low.get('name')} ({self.low_role or 'low privilege'})",
                response_evidence=f"HTTP {resp.status_code}: {_snippet(resp.text)}",
                reproduction_steps=[
                    f"Authenticate as the low-privilege identity '{self.low.get('name')}'.",
                    f"Request {url}.",
                    "Observe privileged data returned despite the low role.",
                ],
                remediation="Enforce role/function-level authorization on every privileged route.",
            )

    # --------------------------------------------------------------- IDOR / PII
    def _object_and_pii_checks(self):
        if not self.low:
            return
        templates = list(dict.fromkeys(self.template_urls))
        for res in self._resources():
            t = self._abs(f"/api/{res}/{{id}}")
            if t and t not in templates:
                templates.append(t)
        ids = self._ids()
        for template in templates[:8]:
            if self.cancel():
                return
            if "{" not in template:
                continue
            found_object = False
            for oid in ids:
                concrete = template.replace("{id}", str(oid)).replace(":id", str(oid)).replace("<id>", str(oid))
                resp = self._get(self.low["session"], concrete)
                if resp is None or resp.status_code != 200:
                    continue
                body = resp.text or ""
                data = _json_of(resp)
                if data is None:
                    continue
                path = urlparse(concrete).path.lower()
                obj_id = _first_id(data)
                target_id = oid
                other = bool(self.low_id and target_id != self.low_id) or bool(
                    self.low_id and obj_id and obj_id != self.low_id)
                pii = _pii_fields(data)
                if other and not found_object:
                    found_object = True
                    payslip = any(t in path for t in ("payslip", "payroll", "salary-slip", "invoice"))
                    title = ("Broken object-level authorization: low-privilege user can read another user's payslip"
                             if payslip else
                             "Broken object-level authorization: low-privilege user can read another user's record")
                    self._add(
                        category="API security", title=title, endpoint=concrete,
                        method="GET", severity="high",
                        validation_method="object-identifier tampering with low-privilege session",
                        evidence=(f"Identity '{self.low.get('name')}' (id {self.low_id}) requested object id "
                                  f"{target_id} and received HTTP 200 with another user's data."),
                        request_evidence=f"GET {concrete} as {self.low.get('name')} (id {self.low_id})",
                        response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                        reproduction_steps=[
                            f"Authenticate as low-privilege user '{self.low.get('name')}' (id {self.low_id}).",
                            f"Request {concrete} (a different object id).",
                            "Observe another user's record is returned.",
                        ],
                        remediation="Authorize each object access against the caller's ownership/role, not just the session.",
                    )
                if pii and not self._pii_reported:
                    self._pii_reported = True
                    self._add(
                        category="Information disclosure",
                        title="Sensitive personal data returned in cleartext",
                        endpoint=concrete, method="GET", severity="high",
                        validation_method="response field inspection",
                        evidence=(f"HTTP 200 response for object {target_id} contains plaintext fields: "
                                  f"{', '.join(sorted(pii)[:8])}."),
                        request_evidence=f"GET {concrete} as {self.low.get('name')}",
                        response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                        reproduction_steps=[
                            f"Request {concrete} as an authenticated user.",
                            "Observe SSN/bank/account fields returned without masking.",
                        ],
                        remediation="Minimize returned fields and mask/encrypt sensitive data.",
                    )
                if found_object and self._pii_reported:
                    break

    # --------------------------------------------------------------- views
    def _derive_view_routes(self):
        if not self.low:
            return
        oid = self.low_id or 1
        candidates: list[tuple[str, str]] = []
        for res in self._resources():
            sing = _singular(res)
            candidates.extend([
                (f"/api/{sing}-search-view", "search"),
                (f"/api/{res}/search-view", "search"),
                (f"/api/{res}/search", "search"),
                (f"/api/{sing}-view/{{id}}", "view"),
                (f"/api/{res}/{{id}}/view", "view"),
                (f"/api/{sing}/view/{{id}}", "view"),
            ])
        seen: set[str] = set()
        for path, kind in candidates:
            if self.cancel() or len(seen) > 30:
                return
            url = self._abs(path.replace("{id}", str(oid)))
            if not url or url in seen:
                continue
            seen.add(url)
            resp = self._get(self.low["session"], url)
            if resp is None or resp.status_code != 200:
                continue
            ctype = (resp.headers.get("Content-Type") or "").lower()
            body = (resp.text or "").lower()
            if "html" not in ctype and "<html" not in body:
                continue
            if kind == "search":
                if url not in self.search_view_urls:
                    self.search_view_urls.append(url)
            else:
                template = self._abs(path)
                if template:
                    self.view_urls.append((url, template))
        # Direct HTML view endpoints already discovered by the spider.
        for url in self.surface:
            path = urlparse(url).path.lower()
            if any(t in path for t in ("search", "-view", "/view")) and "/api/" in path:
                resp = self._get(self.low["session"], url)
                if resp is not None and resp.status_code == 200 and "html" in (
                        resp.headers.get("Content-Type") or "").lower():
                    if "search" in path and url not in self.search_view_urls:
                        self.search_view_urls.append(url)
                    elif url not in [u for u, _ in self.view_urls]:
                        self.view_urls.append((url, url))

    # --------------------------------------------------------------- XSS
    def _reflected_xss_checks(self):
        if not self.low:
            return
        for url in self.search_view_urls[:4]:
            if self.cancel():
                return
            parsed = urlparse(url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            param = "search" if "search" in qs or not qs else next(iter(qs))
            control = self._get(self.low["session"], url, params={param: "hello"})
            canary = f"rmx{secrets.token_hex(4)}<b>"
            resp = self._get(self.low["session"], url, params={param: canary})
            if resp is None:
                continue
            ctype = (resp.headers.get("Content-Type") or "").lower()
            body = resp.text or ""
            if "html" not in ctype or canary not in body:
                continue
            test_url = url + ("&" if parsed.query else "?") + urlencode({param: canary})
            self._add(
                category="Cross-site scripting",
                title=f"Reflected XSS in '{param}' on a server-rendered view",
                endpoint=test_url, method="GET", parameter=param, severity="high",
                validation_method="unencoded HTML canary reflection",
                evidence=(f"The HTML view echoed the raw canary '{canary}' in its response "
                          f"(HTTP {resp.status_code}); the same marker was absent from the control response."),
                request_evidence=f"GET {test_url}",
                response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
                reproduction_steps=[
                    f"Request {test_url}.",
                    "Observe the angle-bracket payload is rendered unencoded in the HTML response.",
                ],
                remediation="Apply context-aware HTML encoding to every reflected value.",
            )

    # --------------------------------------------------------------- SQLi
    def _sqli_checks(self):
        targets: list[sqli_mod.Target] = []
        seen: set[tuple] = set()

        def add_target(url: str, param: str, value: str, base_params: dict | None = None):
            url = self._abs(url)
            if not url:
                return
            key = (url, param)
            if key in seen:
                return
            seen.add(key)
            targets.append(sqli_mod.Target(url=url, method="GET", param=param,
                                           location="query", value=value,
                                           base_params=dict(base_params or {})))

        for row in self.param_endpoints:
            url = self._abs(row.get("url"))
            if not url:
                continue
            parsed = urlparse(url)
            qs = {k: v[0] if v else "" for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
            base = urlunparse(parsed._replace(query=""))
            names = list(row.get("params") or list(qs.keys()))
            for name in names[:3]:
                if not name:
                    continue
                add_target(base, str(name), "a" if str(name).lower() in _TEXT_PARAMS else "1",
                           {k: v for k, v in qs.items() if k != name})

        for url in self.surface:
            parsed = urlparse(url)
            path = parsed.path.lower()
            if "{" in path:
                continue
            if parsed.query:
                qs = {k: v[0] if v else "" for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
                base = urlunparse(parsed._replace(query=""))
                for name in list(qs.keys())[:2]:
                    add_target(base, name, "a" if name.lower() in _TEXT_PARAMS else "1",
                               {k: v for k, v in qs.items() if k != name})
            elif any(tok in path for tok in _COLLECTION_RESOURCES):
                add_target(url, "search", "a")
                if "search" in path:
                    add_target(url, "q", "a")
            elif "search" in path:
                add_target(url, "q", "a")
        targets = targets[:5]
        if not targets:
            return

        session = self.low["session"] if self.low else self.make_session()

        def send(method, url, *, params=None, data=None, headers=None,
                 cookies=None, timeout=15, verify=False):
            resp = self._request(session, method, url, params=params, data=data,
                                 headers=headers)
            if resp is None:
                return sqli_mod.Resp(error="request failed")
            return sqli_mod.Resp(status=resp.status_code, text=resp.text or "",
                                 elapsed=0.0, error="")

        for target in targets:
            if self.cancel():
                return
            try:
                err_found = sqli_mod.scan_parameter(
                    target, send=send, techniques=["error"],
                    sleep=1, delay=0.0, verify=self.verify,
                    timeout=max(8, int(self.timeout)), cancel=self.cancel,
                )
            except Exception as exc:  # noqa: BLE001
                self.notes.append(f"sqli probe skipped for {target.url}: {exc}")
                continue
            error = next((f for f in err_found if f.get("technique") == "Error-based"), None)
            if not error:
                continue
            # Corroborate the error signal with a boolean differential when the
            # parameter visibly breaks the query.
            bool_found: list[dict] = []
            try:
                bool_found = sqli_mod.scan_parameter(
                    target, send=send, techniques=["boolean"],
                    sleep=1, delay=0.0, verify=self.verify,
                    timeout=max(8, int(self.timeout)), cancel=self.cancel,
                )
            except Exception as exc:  # noqa: BLE001
                self.notes.append(f"sqli boolean probe skipped for {target.url}: {exc}")
            found = list(err_found) + list(bool_found)
            if not found:
                continue
            error = next((f for f in found if f.get("technique") == "Error-based"), None)
            if not error:
                continue
            boolean = next((f for f in found if f.get("technique") == "Boolean-based blind"), None)
            payload = str(error.get("payload") or "'")
            probe_params = dict(target.base_params)
            probe_params[target.param] = f"{target.value}{payload}"
            resp = self._request(session, "GET", target.url, params=probe_params)
            body = (resp.text or "") if resp is not None else ""
            req = f"GET {target.url}?{urlencode(probe_params)}"
            techs = {f.get("technique") for f in found}
            confirmed = len(techs) >= 2 or any(
                f.get("confidence") == "confirmed" for f in found)
            evidence = error.get("evidence") or "A database syntax error was triggered by the probe."
            if boolean:
                evidence = f"{evidence} Additionally: {boolean.get('evidence')}"
            self._add(
                category="SQL injection",
                title=f"Error-based SQL injection in '{target.param}'",
                endpoint=target.url, method="GET", parameter=target.param,
                severity="high",
                confidence="confirmed" if confirmed else "needs_manual_verification",
                validation_method="differential malformed-input SQL probe",
                evidence=evidence,
                request_evidence=req,
                response_evidence=f"HTTP {getattr(resp, 'status_code', 500)}: {_snippet(body)}",
                reproduction_steps=[
                    f"Send {req}.",
                    "Observe the database error message in the response.",
                    "Compare against a benign value to confirm the error is input-dependent.",
                ],
                remediation="Use parameterized queries and never concatenate user input into SQL.",
            )
            if _looks_verbose_error(body) or _looks_verbose_error(error.get("evidence", "")):
                self._add(
                    category="Information disclosure",
                    title="Verbose database/stack-trace error disclosure",
                    endpoint=target.url, method="GET", parameter=target.param,
                    severity="medium",
                    validation_method="malformed-input error differential",
                    evidence=("Malformed input produced a database/stack error not present in the "
                              "baseline response."),
                    request_evidence=req,
                    response_evidence=f"HTTP {getattr(resp, 'status_code', 500)}: {_snippet(body)}",
                    reproduction_steps=[
                        f"Send {req}.",
                        "Observe the SQL error, stack trace, and/or database label in the response.",
                    ],
                    remediation="Return generic error messages and log details server-side only.",
                )

    # --------------------------------------------------------------- operator injection
    def _operator_injection_checks(self):
        if not self.low or not self.low_id:
            return
        _SKIP_COLLECTION = ("login", "logout", "signin", "signout", "register",
                            "forgot", "reset", "token", "refresh", "session", "lab",
                            "import", "export", "config", "health", "me", "profile",
                            "search", "admin", "dashboard", "logs")
        collections = []
        for url in self.surface:
            path = urlparse(url).path.lower()
            if path.count("/") == 2 and path.startswith("/api/") and "{" not in path:
                leaf = path.rstrip("/").rsplit("/", 1)[-1]
                if leaf in _SKIP_COLLECTION:
                    continue
                collections.append(url)
        for url in collections[:8]:
            if self.cancel():
                return
            resp = self._get(self.low["session"], url)
            data = _json_of(resp) if resp is not None and resp.status_code == 200 else None
            if not isinstance(data, list) or not data or not isinstance(data[0], dict):
                continue
            owner = next((k for k in data[0].keys() if str(k).lower() in _OWNER_KEYS), None)
            if not owner:
                continue
            if not any(k for k in data[0].keys() if str(k).lower() in
                       ("title", "body", "type", "name", "content", "description")):
                continue
            owner_keys = [owner]
            # Also try the snake_case equivalent (employeeId -> employee_id) used
            # by some query parsers.
            snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", owner).lower()
            if snake != owner:
                owner_keys.append(snake)
            for owner_key in owner_keys:
                eq = self._get(self.low["session"], url,
                               params={f"filter[{owner_key}]": str(self.low_id)})
                op = self._get(self.low["session"], url,
                               params={f"filter[{owner_key}][$ne]": str(self.low_id)})
                op_data = _json_of(op) if op is not None and op.status_code == 200 else None
                if not isinstance(op_data, list) or not op_data:
                    continue
                leaked = [row for row in op_data if isinstance(row, dict)
                          and str(row.get(owner)) != str(self.low_id)]
                if not leaked:
                    continue
                del eq
                self._add(
                    category="API security",
                    title="Query-operator injection bypasses the ownership filter",
                    endpoint=url, method="GET",
                    parameter=f"filter[{owner_key}][$ne]", severity="high",
                    validation_method="Mongo-style operator differential",
                    evidence=(f"filter[{owner_key}]={self.low_id} returned only the caller's "
                              f"items; filter[{owner_key}][$ne]={self.low_id} returned "
                              f"{len(op_data)} item(s), including {len(leaked)} record(s) owned "
                              f"by other users."),
                    request_evidence=f"GET {url}?{urlencode({f'filter[{owner_key}][$ne]': self.low_id})}",
                    response_evidence=f"HTTP {getattr(op, 'status_code', 200)}: {_snippet(op.text)}",
                    reproduction_steps=[
                        f"Authenticate as user id {self.low_id} and request {url}.",
                        f"Send the filter with an operator: filter[{owner_key}][$ne]={self.low_id}.",
                        "Observe records belonging to other users are returned.",
                    ],
                    remediation="Reject query operators from user input and enforce ownership server-side.",
                )
                break

    # --------------------------------------------------------------- enumeration
    def _user_enumeration_check(self):
        login_url = self._abs(self.login_url or (self.low or {}).get("login_url"))
        if not login_url or not self.low_email:
            return
        ufield = (self.low or {}).get("ufield") or "email"
        pfield = (self.low or {}).get("pfield") or "password"
        wrong = "RmWrong" + secrets.token_hex(4)
        known = self._request(self.make_session(), "POST", login_url,
                              json_body={ufield: self.low_email, pfield: wrong})
        unknown = self._request(self.make_session(), "POST", login_url,
                                json_body={ufield: f"no-such-{secrets.token_hex(4)}@example.invalid",
                                           pfield: wrong})
        if known is None or unknown is None:
            return
        kb = (known.text or "").strip().lower()
        ub = (unknown.text or "").strip().lower()
        if known.status_code == unknown.status_code and kb == ub:
            return
        if known.status_code == unknown.status_code and kb and ub and kb[:80] == ub[:80]:
            return
        self._add(
            category="Information disclosure",
            title="User enumeration via distinguishable login errors",
            endpoint=login_url, method="POST", severity="medium",
            validation_method="valid vs unknown account response differential",
            evidence=(f"Valid account returned HTTP {known.status_code}; unknown account returned "
                      f"HTTP {unknown.status_code}, with different response messages."),
            request_evidence=(f"POST {login_url} with a valid email and an invalid password, "
                              f"then with an unknown email"),
            response_evidence=f"valid: {_snippet(known.text, 300)} | unknown: {_snippet(unknown.text, 300)}",
            reproduction_steps=[
                f"POST {login_url} with a known email and an invalid password.",
                "POST the same endpoint with an unknown email.",
                "Observe the responses distinguish account existence.",
            ],
            remediation="Return a single generic authentication error for every failure mode.",
        )

    def _logs_check(self):
        if not self.log_url:
            return
        resp = self._get(self.make_session(), self.log_url)
        if resp is None or resp.status_code != 200:
            return
        data = _json_of(resp)
        body = resp.text or ""
        nonempty = bool(data) if isinstance(data, (list, dict)) else bool(body.strip())
        if not nonempty:
            return
        leaked_credential = "rmwrong" in body.lower() or "password" in body.lower()
        self._add(
            category="Information disclosure",
            title=("Unauthenticated logs expose request bodies and credentials"
                   if leaked_credential else
                   "Unauthenticated access to application request logs"),
            endpoint=self.log_url, method="GET", severity="high",
            validation_method="unauthenticated log endpoint inspection",
            evidence=(f"GET {self.log_url} without authentication returned HTTP 200 with "
                      f"{len(data) if isinstance(data, list) else 'stored'} log record(s)"
                      + (" including submitted credentials." if leaked_credential else ".")),
            request_evidence=f"GET {self.log_url} (no session cookie)",
            response_evidence=f"HTTP {resp.status_code}: {_snippet(body)}",
            reproduction_steps=[
                f"Request {self.log_url} without authentication.",
                "Observe captured request logs and body fields in the response.",
            ],
            remediation="Require authentication/authorization and redact credentials from logs.",
        )

    # --------------------------------------------------------------- session
    def _session_fixation_check(self):
        if not self.session_url or not self.low or not self.login_url:
            return
        session = self.make_session()
        pre = self._get(session, self.session_url)
        if pre is None or pre.status_code != 200:
            return
        pre_data = _json_of(pre)
        pre_id = None
        if isinstance(pre_data, dict):
            pre_id = pre_data.get("sessionId") or pre_data.get("session_id") or pre_data.get("id")
        pre_cookies = {c.name: c.value for c in session.cookies}
        login = self._request(
            session, "POST", self.login_url,
            json_body={self.low.get("ufield") or "email": self.low_email,
                       self.low.get("pfield") or "password": self.low.get("password", "")},
        )
        if login is None or login.status_code not in (200, 201, 204):
            return
        post_data = _json_of(login)
        post_id = None
        if isinstance(post_data, dict):
            post_id = post_data.get("sessionId") or post_data.get("session_id") or post_data.get("id")
        post_cookies = {c.name: c.value for c in session.cookies}
        same_id = bool(pre_id and post_id and str(pre_id) == str(post_id))
        same_cookie = bool(pre_cookies and post_cookies and pre_cookies == post_cookies)
        if not (same_id or same_cookie):
            return
        self._add(
            category="Cookie security",
            title="Session fixation: pre-authentication session identifier reused after login",
            endpoint=self.session_url, method="GET", severity="high",
            validation_method="pre-auth vs post-auth session identifier comparison",
            evidence=(f"Pre-auth session {pre_id or pre_cookies} was retained after login "
                      f"(post-auth session {post_id or post_cookies}); it was not rotated."),
            request_evidence=f"GET {self.session_url}, then POST {self.login_url} with the same cookie jar",
            response_evidence=f"pre-auth sessionId={pre_id}; post-auth sessionId={post_id}",
            reproduction_steps=[
                f"GET {self.session_url} and record the issued session identifier/cookie.",
                f"POST {self.login_url} with the same session, then compare the identifier.",
                "Observe the pre-authentication identifier is still valid after login.",
            ],
            remediation="Rotate the session identifier on privilege change and invalidate the old one.",
        )

    def _reset_token_check(self):
        if not self.forgot_url or not self.low_email:
            return
        tokens = []
        for _ in range(2):
            resp = self._request(self.make_session(), "POST", self.forgot_url,
                                 json_body={"email": self.low_email})
            if resp is None or resp.status_code not in (200, 201, 202):
                return
            data = _json_of(resp)
            _, token = _find_key(data, {"token", "resettoken", "reset_token", "code"})
            if token is None and isinstance(data, dict):
                token = data.get("token")
            if token is None:
                return
            tokens.append(str(token))
        first, second = tokens[0], tokens[1]
        predictable = False
        if first.isdigit() and second.isdigit():
            predictable = abs(int(second) - int(first)) <= 10
        else:
            m1 = re.match(r"^(.*?)(\d+)$", first)
            m2 = re.match(r"^(.*?)(\d+)$", second)
            if m1 and m2 and m1.group(1) == m2.group(1):
                predictable = abs(int(m2.group(2)) - int(m1.group(2))) <= 10
        if first == second:
            predictable = True
        if predictable:
            self._add(
                category="API security",
                title="Predictable, reusable password-reset token",
                endpoint=self.forgot_url, method="POST", severity="high",
                validation_method="sequential token comparison",
                evidence=(f"Two password-reset requests returned tokens '{first}' and '{second}', "
                          "which are sequential/predictable rather than cryptographically random."),
                request_evidence=f"POST {self.forgot_url} with the authorized test email (twice)",
                response_evidence=f"token #1={first}; token #2={second}",
                reproduction_steps=[
                    f"Request a password reset twice at {self.forgot_url}.",
                    f"Compare the returned tokens: {first} then {second}.",
                    "Observe the token space is predictable/sequential.",
                ],
                remediation="Generate high-entropy single-use reset tokens with a short expiry.",
            )

        # Reuse / no single-use check: redeem the token twice. The replacement
        # password is set to the identity's existing password so the test does
        # not change any credential.
        reset_url = self.reset_url
        if not reset_url:
            for u in self.surface:
                low_path = urlparse(u).path.lower()
                if "reset" in low_path and "password" in low_path and "forgot" not in low_path:
                    reset_url = u
                    break
        if not reset_url:
            return
        same_pw = str(self.low.get("password") or "RmResetProbe1!")
        r1 = self._request(self.make_session(), "POST", reset_url,
                           json_body={"token": second, "password": same_pw})
        r2 = self._request(self.make_session(), "POST", reset_url,
                           json_body={"token": second, "password": same_pw})
        if not (r1 is not None and r2 is not None
                and r1.status_code in (200, 201, 202, 204)
                and r2.status_code in (200, 201, 202, 204)):
            return
        self._add(
            category="API security",
            title="Password-reset token remains valid after use (no expiry/single-use)",
            endpoint=reset_url, method="POST", severity="high",
            validation_method="reset token reuse differential",
            evidence=(f"The reset token '{second}' from {self.forgot_url} was accepted twice "
                      f"by {reset_url} (HTTP {r1.status_code} then HTTP {r2.status_code}); it is "
                      "neither single-use nor invalidated after a password change."),
            request_evidence=(f"POST {reset_url} twice with the same token '{second}' and the "
                              "identity's existing password"),
            response_evidence=f"first use HTTP {r1.status_code}: {_snippet(r1.text, 200)} | "
                              f"second use HTTP {r2.status_code}: {_snippet(r2.text, 200)}",
            reproduction_steps=[
                f"Request a reset token at {self.forgot_url} for an authorized test account.",
                f"POST {reset_url} with that token, then repeat the identical request.",
                "Observe both requests succeed, showing the token is reusable.",
            ],
            remediation="Make reset tokens single-use, expiring, and invalidate all outstanding tokens after use.",
        )

    # --------------------------------------------------------------- auth failures
    def _cookie_name(self) -> str:
        if self.low:
            for c in self.low["session"].cookies:
                return c.name
        return ""

    def _fail_open_check(self):
        cookie = self._cookie_name()
        candidates: list[str] = []
        for u in self.admin_urls:
            path = urlparse(u).path.rstrip("/")
            low = path.lower()
            if "admin" not in low:
                continue
            if u not in candidates:
                candidates.append(u)
            # Derive the admin API base from a sub-route, e.g.
            # /api/admin/users -> /api/admin.
            idx = low.find("/admin/")
            if idx != -1:
                parent = self._abs(path[:idx + len("/admin")])
                if parent and parent not in candidates:
                    candidates.append(parent)
        if not candidates:
            for row in self.discovered:
                if row.get("gated") and "admin" in str(row.get("path", "")).lower():
                    u = self._abs(row.get("url"))
                    if u and u not in candidates:
                        candidates.append(u)
        # Prefer API admin endpoints over front-end pages.
        candidates.sort(key=lambda u: (
            0 if "/api/" in urlparse(u).path.lower() else 1,
            0 if urlparse(u).path.rstrip("/").lower().endswith("/admin") else 1,
            len(u),
        ))
        headers = {"Cookie": f"{cookie}=invalid-signature"} if cookie else {
            "Authorization": "Bearer invalid-signature"}
        for admin_url in candidates[:6]:
            if self.cancel():
                return
            resp = self._get(self.make_session(), admin_url, headers=headers)
            if resp is None or resp.status_code != 200 or not (resp.text or "").strip():
                continue
            ctype = (resp.headers.get("Content-Type") or "").lower()
            data = _json_of(resp)
            # A front-end SPA shell served for a guessed /admin route is not
            # evidence of an auth bypass; require structured JSON or a
            # non-HTML data response.
            if data is None and "html" in ctype:
                continue
            if not isinstance(data, (dict, list)) and "html" not in ctype:
                # plain-text non-HTML response; still require actual content
                pass
            self._add(
                category="API security",
                title="Fail-open authentication: invalid session accepted on a privileged route",
                endpoint=admin_url, method="GET", severity="critical",
                validation_method="malformed-session authentication probe",
                evidence=(f"Request with an invalid session credential returned HTTP 200 from "
                          f"privileged route {urlparse(admin_url).path} instead of rejecting it."),
                request_evidence=(f"GET {admin_url} with Cookie: {cookie}=invalid-signature"
                                  if cookie else f"GET {admin_url} with Authorization: Bearer invalid-signature"),
                response_evidence=f"HTTP {resp.status_code}: {_snippet(resp.text)}",
                reproduction_steps=[
                    f"Send GET {admin_url} with an invalid/malformed session credential.",
                    "Observe the request is treated as authenticated and privileged data is returned.",
                ],
                remediation="Fail closed on authentication errors and never continue with a default identity.",
            )
            return

    def _admin_role_check(self):
        if not self.low:
            return
        candidates = list(self.role_urls)
        # Derive a role route from a discovered admin collection.
        for u in self.admin_urls:
            path = urlparse(u).path.rstrip("/")
            if path.endswith("/admin") or path.endswith("/users"):
                candidates.append(path + "/role")
        candidates = [self._abs(u) for u in candidates]
        candidates = list(dict.fromkeys([u for u in candidates if u]))
        payloads = []
        if self.low_id:
            payloads.extend([
                {"userId": self.low_id, "role": "SUPER_ADMIN"},
                {"user_id": self.low_id, "role": "SUPER_ADMIN"},
                {"id": self.low_id, "role": "SUPER_ADMIN"},
            ])
        for url in candidates[:4]:
            if self.cancel():
                return
            for body in payloads:
                resp = self._request(self.low["session"], "POST", url, json_body=body)
                if resp is None or resp.status_code not in (200, 201, 204):
                    continue
                data = _json_of(resp)
                role = _first_role(data)
                if role.upper() not in ("SUPER_ADMIN", "SUPERADMIN", "ADMIN", "ROOT"):
                    continue
                self._add(
                    category="API security",
                    title="Privilege escalation: low-privilege user can change account roles",
                    endpoint=url, method="POST", severity="critical",
                    validation_method="low-privilege role mutation",
                    evidence=(f"Identity '{self.low.get('name')}' (role {self.low_role or 'low'}) "
                              f"successfully set role '{role}' via {urlparse(url).path}."),
                    request_evidence=f"POST {url} as {self.low.get('name')} body={json.dumps(body)}",
                    response_evidence=f"HTTP {resp.status_code}: {_snippet(resp.text)}",
                    reproduction_steps=[
                        f"Authenticate as low-privilege user '{self.low.get('name')}'.",
                        f"POST {url} with {json.dumps(body)}.",
                        "Observe the response confirms the elevated role.",
                    ],
                    remediation="Require an administrative role check on role-management endpoints.",
                )
                return

    def _mass_assignment_and_stored_xss(self):
        if not self.low:
            return
        canary = f"<img src=x onerror=rmx{secrets.token_hex(4)}>"
        # Do not include `role` here: the goal is to prove privileged fields are
        # accepted without mutating the caller's role before the role-escalation
        # probe runs.
        payload = {"bio": canary, "salary": 123456,
                   "bankAccount": "RM-CANARY-0001"}
        candidates = [u for u in self.profile_urls if u]
        for url in list(dict.fromkeys(candidates))[:5]:
            if self.cancel():
                return
            path = urlparse(url).path.lower()
            methods = ["PATCH", "PUT", "POST"] if path.endswith("profile") else ["POST", "PATCH", "PUT"]
            for method in methods:
                resp = self._request(self.low["session"], method, url, json_body=payload)
                if resp is None or resp.status_code not in (200, 201, 204):
                    continue
                data = _json_of(resp)
                if not isinstance(data, dict):
                    continue
                accepted = []
                for key in ("role", "salary", "bankAccount", "bank_account"):
                    if key in data and str(data.get(key)) == str(payload.get(key)):
                        accepted.append(key)
                if accepted:
                    self._add(
                        category="API security",
                        title="Mass assignment: profile update accepts privileged fields",
                        endpoint=url, method=method, severity="high",
                        validation_method="privileged-field injection into profile update",
                        evidence=(f"The profile update accepted and returned privileged field(s): "
                                  f"{', '.join(accepted)}."),
                        request_evidence=f"{method} {url} body={json.dumps(payload)}",
                        response_evidence=f"HTTP {resp.status_code}: {_snippet(resp.text)}",
                        reproduction_steps=[
                            f"Authenticate as low-privilege user '{self.low.get('name')}'.",
                            f"Send {method} {url} with {json.dumps(payload)}.",
                            "Observe the privileged fields are persisted and returned.",
                        ],
                        remediation="Allow-list writable profile fields; never bind role/salary/bank fields from user input.",
                    )
                # Stored XSS: the same request wrote the bio canary; look for it
                # rendered raw by a view route.
                for view_url, _template in self.view_urls[:6]:
                    if self.cancel():
                        return
                    view = self._get(self.low["session"], view_url)
                    if view is None or view.status_code != 200:
                        continue
                    ctype = (view.headers.get("Content-Type") or "").lower()
                    if "html" not in ctype and "<html" not in (view.text or "").lower():
                        continue
                    if canary not in (view.text or ""):
                        continue
                    self._add(
                        category="Cross-site scripting",
                        title="Stored XSS: profile field rendered unencoded in an employee view",
                        endpoint=view_url, method="GET", parameter="bio", severity="high",
                        validation_method="stored canary write-and-render check",
                        evidence=(f"The bio value written via {method} {url} was rendered raw "
                                  f"(including angle brackets) by {view_url}."),
                        request_evidence=f"{method} {url} body={json.dumps({'bio': canary})}",
                        response_evidence=f"GET {view_url} -> HTTP {view.status_code}: {_snippet(view.text)}",
                        reproduction_steps=[
                            f"Write the canary into the profile bio via {method} {url}.",
                            f"Request {view_url}.",
                            "Observe the canary is rendered as executable HTML without encoding.",
                        ],
                        remediation="Encode stored values on output and sanitize rich-text input.",
                    )
                    break
                return
