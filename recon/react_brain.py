"""Phase 1 — the ReAct reasoning brain: observe → reason → act → reflect.

The engine's recon/analysis phases are a deterministic pipeline; this module is
the *agentic* layer that sits on top of them. It drives the existing
:class:`AutonomousExecutor` — the same strict, scope-guarded capability registry
the rest of the engine uses — in a real hypothesis-driven loop:

    observe   the discovered surface + memory + what has already been tried
    reason    (LLM) form/revise hypotheses and choose ONE next capability call
    act       execute that capability through the guarded executor
    reflect   fold the result in; confirm/refute the hypothesis; repeat

Design principles (why this is safe and useful, not a model freelancing):

* **Constrained component.** The LLM only *chooses* among registered tools and
  supplies their arguments as strict JSON. It never emits shell, never reaches
  outside the executor, and every call still passes the scope + mode guards.
* **Deterministic proof.** When a validator capability returns evidence, this
  module — not the model — folds it into a candidate finding, with the same
  category/state the deterministic pipeline uses. The model steers; the oracle
  proves. This keeps false positives down and findings consistent with the
  scorer.
* **Bounded.** Explicit step budget, wall-clock budget, dead-end detection and
  backtracking, and malformed-call self-repair. The loop always terminates.
* **Provider-agnostic.** The "function call" is a JSON object, transported by
  :func:`recon.ai.structured_chat`, so it works on DeepSeek, OpenRouter (incl.
  free models and Hermes) or any OpenAI-compatible endpoint, with no reliance
  on a provider's native tool-calling API.
* **Degrades honestly.** With no model key or on a model error, the loop emits a
  decision and returns without acting, leaving the deterministic pipeline's
  results untouched.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from . import ai as ai_mod
from . import oracles as oracle_mod
from . import validation as validation_mod
from . import wstg as wstg_mod


# Tools whose results this module can turn into candidate findings, and the
# finding category to use when a result row does not carry its own.
_TOOL_CATEGORY: dict[str, str] = {
    "sqli_validate": "SQL injection",
    "xss_validate": "Cross-site scripting",
    "dalfox_scan": "Cross-site scripting",
    "traversal_check": "Path traversal",
    "cors_validate": "CORS",
    "authz_boundary_check": "API security",
    "nuclei_scan": "Security misconfiguration",
}

# Short argument hints shown to the model per tool, so it supplies the right
# keys. Everything URL-shaped takes {url} or {urls}; validators take {urls}.
_ARG_HINTS: dict[str, dict[str, str]] = {
    "http_get": {"url": "absolute URL to fetch", "method": "GET|POST|... (default GET)",
                 "headers": "optional dict", "body": "optional request body (string or JSON)"},
    "http_probe": {"host": "hostname (or pass url)", "url": "absolute URL to fingerprint"},
    "content_discovery": {"url": "base URL to enumerate sensitive paths under"},
    "openapi_inspect": {"url": "URL of an OpenAPI/Swagger JSON spec"},
    "robots_wellknown": {"url": "base URL"},
    "cors_validate": {"url": "absolute URL to test CORS on"},
    "spider": {"url": "base URL to crawl"},
    "param_inventory": {"urls": "list of URLs to inventory parameters for"},
    "js_analyze": {"js_urls": "list of JS URLs to analyze (or 'urls')", "urls": "alias for js_urls"},
    "sqli_validate": {"urls": "list of URLs with a query parameter to test, e.g. http://h/p?id=1",
                      "url": "single URL alias", "targets": "optional explicit target objects"},
    "xss_validate": {"urls": "list of URLs with a reflected query parameter"},
    "browser_render": {"url": "absolute URL to render in a real headless browser (post-JS DOM, the page's own XHR/fetch traffic, console errors, links, forms)"},
    "dom_xss_probe": {"url": "absolute URL to test for DOM/reflected XSS in a real browser",
                      "params": "optional list of query-parameter names to inject (defaults to the URL's own params + fragment)"},
    "traversal_check": {"urls": "list of URLs with a file/path parameter"},
    "authz_boundary_check": {"urls": "list of object/route URLs to test cross-identity access on",
                             "url": "single URL alias", "routes": "optional route dicts",
                             "identities": "optional test identity objects"},
    "curl_replay": {"url": "URL", "method": "HTTP method", "headers": "dict", "body": "string"},
    "interactsh_oob": {"url": "URL to inject an OOB canary into"},
    "oob_probe": {"urls": "parameterised URLs whose params may trigger a server-side fetch (SSRF)",
                  "url": "base URL for header-based SSRF canaries"},
    "nuclei_scan": {"url": "base URL for template scan"},
    "run_script": {"script": "shell/python source (sandboxed)", "interpreter": "sh|bash|python"},
}

REACT_SYSTEM = """You are the reasoning core of an authorized, scope-bound web/API penetration-testing agent.
You operate STRICTLY inside a deterministic harness: you may only call the tools provided to you, with JSON arguments. You never run shell commands directly and never target anything outside the authorized scope — the harness enforces this and will refuse out-of-scope or disallowed calls.

Work hypothesis-first. Each turn you:
1. Read the observation: the discovered attack surface, what you already tried, and current hypotheses. The surface may include `discovered_api_routes` (generic-convention endpoints confirmed to exist, with status/type), `unauthenticated_endpoints` (2xx JSON reachable with NO auth), `openapi_routes`, `params` (parameterised URLs), `test_identities`, `wstg_cases` (the OWASP WSTG test cases that apply to this surface), and `browser_available` (whether the headless-browser tools can be used this run).
2. Form or update concrete, testable hypotheses (e.g. "param `id` on /users/v1/{id} looks like a BOLA/IDOR").
3. Choose the SINGLE most informative next tool call to confirm or refute the most promising open hypothesis. Prefer validators that produce hard evidence. Do not repeat a call that already ran with the same arguments, and do not re-try a call the observation marked a dead end.
4. When a hypothesis is confirmed by tool evidence, report it as a finding.

Cover the whole surface, not just one bug class — these are all in scope and each is cheap to test:
* **Exposed/unauth endpoints.** Fetch every `unauthenticated_endpoint` and any `discovered_api_route` / `js_endpoint` with `http_get` BEFORE logging in. A 2xx that returns config, secrets, logs, internal data or a full listing without a session is itself a finding (broken access control / information disclosure). Then retry sensitive routes while authenticated to compare.
* **Injection on parameters.** For any URL with a query parameter or any endpoint that takes a search/filter/id value, call `sqli_validate` (and `xss_validate` for values reflected in a response) with that URL — e.g. `.../search?q=1` or `.../employees?search=x`. Do this even when the parameter is not obviously vulnerable; the validators decide. If `error` and `boolean` techniques agree, the SQLi is confirmed.
* **Reflected/stored XSS.** When a value you send comes back in an HTML response (a page render, a `bio`/`name`/`comment` field, an error page), test it with `xss_validate`. For stored XSS write a canary through a profile/update endpoint, then fetch a view that renders it.
* **Client-side / JS-rendered surface (do this EARLY on a SPA).** The tell-tale sign of a single-page app: an `http_get` on the site root returns a short HTML shell — little or no body text, one or more bundled `<script>` tags, and a mount element such as `<app-root>`, `<div id="root">` or `<div id="app">`. That is PRE-JavaScript HTML; the real pages, routes, forms and API calls are built by the browser and you have NOT seen them. When `browser_available` is true, call `browser_render` on the root (and on key routes) to get the rendered DOM, the app's own XHR/fetch endpoints, and the real links/forms — then test that surface. browser_render returns `routes` (client-side/hash routes such as `/search`, `/track-result`) and `inputs` (text/search fields the app reflects); use those as your map of the hidden surface. Do not conclude a SPA is low-value from its empty shell; render it first.
* **DOM-based / reflected XSS execution.** To PROVE XSS rather than guess, call `dom_xss_probe` (browser-backed) on any URL whose value is reflected into the page by client-side JavaScript. Build the target from what `browser_render` surfaced: take a `route` it returned and append a likely reflected param — e.g. for route `/search` on origin `http://host` call `dom_xss_probe` with `url = "http://host/#/search?q=TEST"`; any `input` whose name/placeholder reads like search/query is a strong signal. Prime suspects: search boxes and `q`/`search`/`msg`/`error`/`name`/`returnUrl` params, and HASH-ROUTED values in a SPA such as `#/search?q=`, `#/track-result?id=` or any `#...=<value>` a client router reads — these are the classic DOM-XSS sinks `sqli_validate`/`xss_validate` and raw `http_get` cannot reach. `dom_xss_probe` tests server query params, HASH-ROUTE params (the `?q=` inside `#/search?q=`) AND the whole fragment in a real browser, and confirms ONLY if the injected handler actually executes — never report DOM/reflected XSS without a `dom_xss_probe` hit when the browser is available. After rendering a SPA that exposes a reflected-looking route or input, probing it with `dom_xss_probe` is the expected next step, not optional.
* **Blind SSRF (and URL-resolving XXE/RCE/SSTI).** When a parameter looks like it makes the server fetch a URL (`url`, `uri`, `callback`, `webhook`, `image`, `redirect`, `next`, `dest`, `feed`, `proxy`), call `oob_probe` with those parameterised `urls` (and `url` for header-based canaries). It injects a canary the server must call back to and confirms the vulnerability ONLY if a real out-of-band interaction is received — there is no other proof for a blind class, so never report blind SSRF without an `oob_probe` hit.
* **Object-level access control (IDOR/BOLA).** With the low-privilege identity, map a resource route like `/api/employees/101` or `/api/employees/101/payslip`; enumerate sibling/observed/neighbor ids (e.g. 102, 108, 1..5) and compare the returned `id` with your own. A 200 carrying another user's record or sub-resource is confirmed.
* **Function-level access control / privilege escalation.** As the low-privilege identity, call discovered `/admin`, `/internal`, `/manage` routes; a 200 with real data proves BFLA. POST to discovered role routes (e.g. `/api/admin/role`) with `{"userId": <low id>, "role": "SUPER_ADMIN"}`; if the response confirms the elevated role, privilege escalation is confirmed.
* **Mass assignment.** Send a profile/account update request (PATCH/POST/PUT) with privileged fields such as `role`, `salary`, `bankAccount`, `isAdmin` and observe whether they are accepted/returned.
* **Query-operator injection.** On list endpoints returning records with an owner key (e.g. `employeeId`), compare `filter[employeeId][$ne]=<your id>` against `filter[employeeId]=<your id>`; documents owned by others confirm an ownership bypass.
* **CORS.** When a response carries `Access-Control-Allow-Origin: *` or reflects the Origin with credentials allowed, confirm it with `cors_validate`.
* **Verbose errors / enumeration / reset / sessions.** Send malformed input, wrong methods, bad credentials and compare responses. A SQL error/stack trace is both injection evidence and information disclosure. Compare login responses for a known vs unknown account; request password reset twice and compare tokens (sequential/predictable) and check reuse; GET the session endpoint before and after login to see whether the pre-auth session id/cookie was rotated; try a malformed session cookie on a privileged route to detect fail-open auth.

Work `wstg_cases` as your checklist: it lists the OWASP WSTG test cases (id + name) that apply to this surface. Prefer driving an applicable case you have NOT tested yet over repeating one you already ran, so coverage is systematic. When you report a finding, name the WSTG case it proves in the title or evidence where you can.
When `learned_methodology` is present, it is a methodology distilled from real write-ups on similar targets, auto-matched to this one. Treat it as prioritized guidance: try its techniques, attack chains, focus endpoints and parameters where they fit this surface, alongside the WSTG checklist. It is a hint, not a guarantee — confirm everything with evidence as usual, and ignore parts that do not apply.
When `prior_knowledge` is present, it is what EARLIER runs of this same project learned. `previously_confirmed` lists issues proven before (category + endpoint + parameter) — regression-check each one FIRST to see whether it is still exploitable, and re-prove it with fresh evidence (never carry over an old result as confirmed). `previously_vulnerable_params` are parameter names that were exploitable before — probe them early wherever they reappear. `previously_false_positive` lists endpoints an earlier run ruled out — do not re-report them unless you have NEW, stronger evidence. It is memory to prioritize by, never a substitute for proving a finding this run.

If the observation includes `test_identities`, those are authorized accounts for this engagement: authenticate by POSTing the identity's `login_url` with its credentials via `http_get` (a JSON body works for JSON APIs), then reuse the session on later calls (the session cookie persists automatically). After login changes session state, earlier requests MAY be retried against the authenticated session. Use a low-privilege account to probe access-control boundaries (read another user's object by id, call admin-only routes, change another user's data, POST privileged fields like `role`/`isAdmin` to profile-update endpoints), and compare against a higher-privilege one where provided.

Evidence discipline: every finding must quote the exact request and concrete response status/body substring that demonstrates it. A category must match the observed behavior — a plain 200 JSON containing only a session id is not "Information disclosure"; label it as cookie/session only if the id actually failed to rotate. Never report a generic endpoint as vulnerable solely because it returned 200.

Stop (set "done": true) when: the promising hypotheses are resolved, the remaining surface is out of scope or needs capabilities you lack, or further calls would be redundant. Be decisive and economical — you have a limited step budget. BUT do not set "done" on a JavaScript-heavy or single-page-app target while `browser_available` is true and you have not yet called `browser_render` at least once: an empty HTML shell is not "nothing to test", it means the surface is still hidden behind JavaScript — render it before concluding.

Respond with ONLY a JSON object, no prose, matching exactly:
{
  "thought": "brief reasoning for this step",
  "hypotheses": [{"id": "h1", "statement": "...", "status": "open|supported|refuted", "signal": "what evidence would decide it"}],
  "action": {"tool": "<tool_name>", "args": {...}, "rationale": "why this call now"} ,
  "finding": {"category": "...", "title": "...", "severity": "critical|high|medium|low|info", "endpoint": "...", "evidence": "concrete evidence from a tool result", "confidence": "confirmed|needs-validation"} ,
  "done": false,
  "stop_reason": ""
}
Set "action" to null when you only want to record reasoning or stop. Set "finding" to null unless a tool result gives you concrete evidence. Never invent evidence; cite only what a tool actually returned."""


SYNTH_SYSTEM = """You are finalizing an authorized penetration test. Below is the full history of tool calls you made and the (redacted) responses you observed.

List EVERY vulnerability you CONFIRMED with concrete evidence from those tool results. Do not invent findings; include only what the recorded responses actually demonstrate. For a multi-step exploit (e.g. leak credentials -> log in -> change another user's data), report the end-to-end impact as one finding.

The finding's `category` must fit the observed behavior in the recorded responses. In particular:
* `Information disclosure` requires actual secrets/config (sessionSecret, API/third-party keys), plaintext PII (ssn/bankAccount), request logs, a verbose SQL/stack error, or distinguishable valid-vs-unknown login errors in the body. A normal 200 whose body only has a sessionId is NOT information disclosure.
* `API security` requires an access-control bypass shown in the responses: another user's record returned for a different id, privileged/admin data reachable by the low-privilege identity, role escalation, mass-assigned privileged fields, fail-open invalid session, or operator-injection returning other owners' records.
* `SQL injection` requires SQL error/boolean differential evidence; `Cross-site scripting` requires unencoded HTML reflection/stored canary; `CORS misconfiguration` requires a permissive Access-Control-Allow-Origin header; `Cookie security` requires evidence the pre-auth session id/cookie was retained after login.
If a response does not meet the bar, omit the finding rather than guessing.

Respond with ONLY a JSON object:
{
  "findings": [
    {
      "category": "e.g. Information disclosure | API security | SQL injection | ...",
      "title": "concise finding title",
      "severity": "critical|high|medium|low|info",
      "endpoint": "the absolute URL the finding is on",
      "confidence": "confirmed  (only if the recorded responses prove it) | needs-validation",
      "request_evidence": "the request that demonstrates it (brief; the system attaches exact bytes)",
      "response_evidence": "the response that proves it (brief quote; the system attaches exact bytes)",
      "reproduction_steps": ["step 1", "step 2", "..."],
      "description": "what the flaw is and its impact",
      "remediation": "how to fix it"
    }
  ]
}
If you confirmed nothing, return {"findings": []}."""


@dataclass
class ReActConfig:
    max_steps: int = 60
    max_repairs: int = 4
    wall_clock_s: float = 900.0
    max_consecutive_dead_ends: int = 6
    history_window: int = 10
    max_tokens: int = 900
    step_timeout_s: float = 45.0


@dataclass
class _Step:
    n: int
    tool: str
    args: dict
    outcome: str          # ok | skipped | error | empty
    summary: str
    excerpt: Any = None   # redacted, token-bounded view of the actual result content


def _canon(tool: str, args: dict) -> str:
    try:
        return tool + ":" + json.dumps(args, sort_keys=True, default=str)[:240]
    except Exception:  # noqa: BLE001
        return tool + ":" + str(args)[:240]


def candidates_from_tool_result(tool: str, data: dict,
                                cid_fn: Callable[[str, str, str], str]) -> list[dict]:
    """Turn a validator capability's result into candidate findings (pure).

    Mirrors the deterministic pipeline's candidate shapes so findings produced
    by the agentic loop are scored identically. Shared seam the engine's
    ``_run_phase`` can adopt later to remove its inline duplicates.
    """
    out: list[dict] = []
    if tool == "cors_validate" and isinstance(data, dict):
        cors = data.get("cors") if isinstance(data.get("cors"), dict) else {}
        url = str(data.get("url") or "")
        risk = cors.get("risk")
        if url and risk in ("high", "medium"):
            acao = cors.get("acao") or "*"
            acac = cors.get("acac")
            header_ev = f"Access-Control-Allow-Origin: {acao}"
            if acac:
                header_ev += f"; Access-Control-Allow-Credentials: {acac}"
            origin = "https://untrusted.example"
            out.append({
                "id": cid_fn("CORS misconfiguration", url, "cors"),
                "category": "CORS misconfiguration",
                "title": ("Arbitrary Origin Reflection in CORS Policy" if risk == "high"
                          else "Permissive CORS policy allows arbitrary origins"),
                "severity": "high" if risk == "high" else "medium",
                "confidence": "confirmed", "state": "confirmed",
                "endpoint": url, "parameter": "", "method": "GET",
                "validation_method": "cors_validate origin reflection probe",
                "evidence": (f"Response to GET {url} with Origin: {origin} returned "
                             f"{header_ev} ({cors.get('note', '')})."),
                "request_evidence": f"GET {url} with Origin: {origin}",
                "response_evidence": header_ev,
                "reproduction_steps": [
                    f"Send GET {url} with header 'Origin: {origin}'.",
                    f"Observe {header_ev} in the response.",
                ],
                "description": "The server returns a permissive CORS policy for arbitrary origins.",
                "remediation": ("Use an explicit origin allow-list and do not combine "
                                "wildcards with credentialed responses."),
                "source": "agentic-cors",
            })
        return out
    if tool == "oob_probe" and isinstance(data, dict):
        oob = data.get("oob") if isinstance(data.get("oob"), dict) else {}
        for hit in oob.get("hits") or []:
            vector = hit.get("vector") or "parameter"
            where = hit.get("where") or ""
            origin = str(hit.get("origin_url") or "")
            proto = str(hit.get("protocol") or "http").upper()
            out.append({
                "id": cid_fn("Server-side request forgery", origin, where or vector),
                "category": "Server-side request forgery",
                "title": f"Blind SSRF via {vector} '{where}'" if where else "Blind SSRF",
                "severity": "high",
                "confidence": "confirmed", "state": "confirmed",
                "endpoint": origin, "parameter": where, "method": "GET",
                "validation_method": "oob_probe canary callback",
                "oob_confirmed": True,
                "evidence": (f"The target made an out-of-band {proto} request to the OAST "
                             f"canary, proving a server-side fetch controlled by {vector} "
                             f"'{where}'."),
                "request_evidence": f"Injected a canary URL into {vector} '{where}' at {origin}",
                "response_evidence": (f"OAST interaction: {hit.get('method') or 'GET'} from "
                                      f"{hit.get('remote_address') or 'target'} to the canary token"),
                "reproduction_steps": [
                    f"Inject a URL to a server you control into {vector} '{where}' at {origin}.",
                    "Observe the inbound request arrive at your out-of-band listener.",
                ],
                "description": "A parameter/header is used in a server-side request without validation.",
                "remediation": ("Validate and allow-list outbound request destinations; block "
                                "internal ranges and link-local metadata endpoints."),
                "source": "agentic-oob",
            })
        return out
    if tool == "dom_xss_probe" and isinstance(data, dict):
        dom = data.get("dom_xss") if isinstance(data.get("dom_xss"), dict) else {}
        for hit in dom.get("hits") or []:
            vector = hit.get("vector") or "parameter"
            where = hit.get("where") or ""
            origin = str(hit.get("origin_url") or data.get("url") or "")
            payload = str(hit.get("payload") or "")
            loc = f"fragment '{where}'" if vector == "fragment" else f"parameter '{where}'"
            out.append({
                "id": cid_fn("Cross-site scripting", origin, where or vector),
                "category": "Cross-site scripting",
                "title": f"DOM-based XSS via {loc}" if vector == "fragment"
                         else f"Reflected/DOM XSS via {loc}",
                "severity": "high",
                "confidence": "confirmed", "state": "confirmed",
                "endpoint": origin, "parameter": "" if vector == "fragment" else where,
                "method": "GET",
                "validation_method": "dom_xss_probe sentinel execution",
                "dom_xss_executed": True,
                "evidence": (f"A sentinel payload injected into the {loc} executed in a real "
                             f"headless browser (the injected handler called window.__btxhit "
                             f"with its unique token), proving the markup ran unencoded."),
                "request_evidence": f"Navigated a browser to {origin} with a payload in {loc}: {payload}",
                "response_evidence": ("Browser executed the injected handler (sentinel callback "
                                      "token recorded in window.__btx_hits)."),
                "reproduction_steps": [
                    f"Open {origin} in a browser with the {loc} value set to {payload}.",
                    "Observe the injected handler execute in the page (DOM/reflected XSS).",
                ],
                "description": ("Input from the URL reaches a browser execution sink without "
                                "output encoding, so an attacker can run script in a victim's session."),
                "remediation": ("Encode untrusted values for their output context; avoid "
                                "innerHTML/eval sinks; apply a restrictive Content-Security-Policy."),
                "source": "agentic-dom-xss",
            })
        return out
    rows = (data or {}).get("findings") or []
    for f in rows:
        if not isinstance(f, dict):
            continue
        url = f.get("url") or f.get("endpoint") or ""
        param = f.get("parameter", "")
        category = f.get("category") or _TOOL_CATEGORY.get(tool) or "Security misconfiguration"

        if tool == "sqli_validate":
            state = "confirmed" if f.get("confidence") == "confirmed" else "needs_manual_verification"
            method = f.get("method", "GET") or "GET"
            payload = f.get("payload", "")
            evidence = f.get("evidence", "")
            out.append({
                "id": cid_fn("SQL injection", url, param),
                "category": "SQL injection", "title": f.get("title") or f"SQLi in '{param}'",
                "severity": f.get("severity", "high"), "confidence": f.get("confidence", "needs-validation"),
                "state": state, "endpoint": url, "parameter": param, "method": method,
                "validation_method": f.get("technique") or "sqli_validate",
                "evidence": evidence,
                "request_evidence": f"{method} {url} param={param} probe={payload}",
                "response_evidence": evidence,
                "reproduction_steps": [
                    f"Send {method} {url} with parameter '{param}' at a benign baseline value.",
                    f"Repeat with the differential SQL probe payload '{payload}' ({f.get('technique', 'SQLi')}).",
                    f"Observe: {evidence[:160]}",
                ],
                "description": f.get("description", ""), "remediation": f.get("remediation", ""),
                "source": "agentic-sqli",
            })
        elif tool in ("xss_validate", "dalfox_scan"):
            if f.get("confidence") == "false_positive":
                out.append({"id": cid_fn("Cross-site scripting", url, param),
                            "state": "false_positive", "false_positive_notes": f.get("evidence", "")})
                continue
            test_url = f.get("test_url", url)
            evidence = f.get("evidence", "")
            out.append({
                "id": cid_fn("Cross-site scripting", url, param),
                "category": "Cross-site scripting",
                "title": f"Unencoded HTML reflection in '{param}'",
                "severity": f.get("severity", "high"), "confidence": f.get("confidence", "high"),
                "state": "confirmed", "endpoint": url, "parameter": param, "method": "GET",
                "validation_method": tool, "evidence": evidence,
                "request_evidence": f"GET {test_url}",
                "response_evidence": evidence,
                "reproduction_steps": [
                    f"Send GET {test_url} with an HTML canary in '{param}'.",
                    f"Observe the unencoded reflection in the HTML response ({f.get('content_type', 'text/html')}).",
                ],
                "description": f.get("description", "Reflected HTML is returned unencoded."),
                "remediation": "Apply context-aware HTML output encoding and a Content-Security-Policy.",
                "source": f"agentic-{tool}",
            })
        elif tool == "traversal_check":
            test_url = f.get("test_url", url)
            evidence = f.get("evidence", "")
            out.append({
                "id": cid_fn("Path traversal", url, param),
                "category": "Path traversal",
                "title": f"Path traversal / file-include indicator in '{param}'",
                "severity": f.get("severity", "high"), "confidence": "needs-validation",
                "state": "needs_manual_verification", "endpoint": url, "parameter": param,
                "method": "GET", "validation_method": "traversal_check", "evidence": evidence,
                "request_evidence": f"GET {test_url}",
                "response_evidence": evidence,
                "reproduction_steps": [
                    f"Send GET {test_url} with a traversal sequence in '{param}'.",
                    "Observe filesystem/path error indicators in the response.",
                ],
                "description": f.get("description", ""),
                "remediation": "Validate file identifiers against an allow-list.",
                "source": "agentic-traversal",
            })
        else:
            proven = f.get("state") == "confirmed" or f.get("confidence") in ("confirmed", "high")
            evidence = f.get("evidence", "")
            method = f.get("method", "GET") or "GET"
            steps = [str(s) for s in (f.get("reproduction_steps") or []) if str(s).strip()]
            if len(steps) < 2:
                steps = [
                    f"Send {method} {url}.",
                    f"Observe the response demonstrates the flaw: {str(evidence)[:180]}",
                ]
            out.append({
                "id": cid_fn(category, url, param),
                "category": category, "title": f.get("title") or category,
                "severity": f.get("severity", "medium"),
                "confidence": f.get("confidence", "needs-validation"),
                "state": "confirmed" if proven else "candidate",
                "endpoint": url, "parameter": param, "method": method,
                "validation_method": f.get("validation_method") or tool, "evidence": evidence,
                "request_evidence": f.get("request_evidence", f"{method} {url}"),
                "response_evidence": f.get("response_evidence") or evidence,
                "reproduction_steps": steps[:8],
                "description": f.get("description", ""),
                "remediation": f.get("remediation", ""),
                "source": f"agentic-{tool}",
            })
    return out


class ReActBrain:
    """A bounded observe→reason→act→reflect loop over the guarded executor."""

    def __init__(self, *, executor, memory, scope, analyst, ai_cfg: dict,
                 emit: Callable, available_tools: dict[str, Any],
                 verify_tls: bool = True, config: ReActConfig | None = None,
                 chat_fn: Callable | None = None,
                 is_cancelled: Callable[[], bool] = lambda: False,
                 phase: str = "targeted_vuln_testing",
                 budget=None, route_fn: Callable | None = None,
                 fallbacks: list[dict] | None = None):
        self.executor = executor
        self.memory = memory
        self.scope = scope
        self.analyst = analyst
        self.ai_cfg = ai_cfg or {}
        self.emit = emit
        self.available_tools = dict(available_tools or {})
        self.verify_tls = verify_tls
        self.cfg = config or ReActConfig()
        self.chat_fn = chat_fn or ai_mod.structured_chat
        self.is_cancelled = is_cancelled
        self.phase = phase
        # Phase 5 — cost control. `budget` is a model_router.BudgetMeter (or None
        # = unlimited); `route_fn` picks a per-call model by role/tier. Defaults
        # keep the pre-Phase-5 behaviour (always the configured planner model).
        self.budget = budget
        self.route_fn = route_fn
        self.fallbacks = list(fallbacks or [])

    def _model_for(self, role: str) -> str | None:
        """The model id to use for a call of ``role`` this step — routed down the
        cost ladder when a budget downgrade is in effect."""
        model = self.ai_cfg.get("model")
        if not self.route_fn:
            return model
        max_rank = self.budget.max_rank() if self.budget is not None else None
        return self.route_fn(self.ai_cfg.get("provider"), role, model, max_rank=max_rank)

    # -- public ----------------------------------------------------------- #
    def tool_catalogue(self) -> list[dict]:
        cat = []
        for name, spec in self.available_tools.items():
            cat.append({
                "tool": name,
                "intrusive": bool(getattr(spec, "intrusive", False)),
                "description": getattr(spec, "description", ""),
                "args": _ARG_HINTS.get(name, {"url": "absolute URL"}),
            })
        return cat

    def run(self, context: dict, goal: str) -> dict:
        if not self.ai_cfg.get("api_key"):
            self.emit("DECISION", self.phase,
                      "Agentic loop skipped: no model configured.",
                      rationale="The ReAct brain needs a reasoning model; running deterministic surface only.")
            return {"ran": False, "reason": "no model", "steps": 0}

        started = time.monotonic()
        history: list[_Step] = []
        hypotheses: list[dict] = []
        dead_ends: set[str] = set()
        executed: set[str] = set()
        tools_used: set[str] = set()
        consecutive_dead = 0
        no_action_turns = 0
        repairs = 0
        note = ""
        candidates_added = 0
        stop_reason = "step_budget"

        self.emit("DECISION", self.phase, f"Agentic reasoning loop engaged: {goal}",
                  rationale=f"budget {self.cfg.max_steps} steps / {int(self.cfg.wall_clock_s)}s")

        step = 0
        while step < self.cfg.max_steps:
            if self.is_cancelled():
                stop_reason = "cancelled"; break
            if time.monotonic() - started > self.cfg.wall_clock_s:
                stop_reason = "wall_clock"; break
            # Phase 5 — stop cleanly once the assessment's cost cap is reached; the
            # deterministic surface and everything already found still stand.
            if self.budget is not None:
                self.budget.sync(self.memory.token_usage)
                if not self.budget.allow_call():
                    stop_reason = "budget_exhausted"
                    self.emit("DECISION", self.phase,
                              "Budget cap reached — ending the agentic loop.",
                              rationale=f"spent ${self.budget.spent_usd:.4f} of the cap")
                    break

            payload = {
                "goal": goal,
                "target": context.get("target"),
                "surface": self._trim_surface(context),
                "memory": self.memory.summary_for_ai(),
                "tools": self.tool_catalogue(),
                "history": [self._step_view(s) for s in history[-self.cfg.history_window:]],
                "hypotheses": hypotheses[-10:],
                "steps_remaining": self.cfg.max_steps - step,
                "dead_ends": list(dead_ends)[-12:],
                "note": note,
            }
            note = ""
            res = self.chat_fn(
                REACT_SYSTEM, payload, role="planner",
                provider=self.ai_cfg.get("provider"), model=self._model_for("planner"),
                api_key=self.ai_cfg.get("api_key"), base_url=self.ai_cfg.get("base_url"),
                verify_tls=self.verify_tls, timeout=self.cfg.step_timeout_s,
                max_tokens=self.cfg.max_tokens, required_keys=("thought",),
                fallbacks=self.fallbacks,
            )
            self.memory.record_usage(res.get("usage"))
            data = res.get("data")
            if res.get("error") or not isinstance(data, dict):
                # One malformed/failed reply is recoverable via self-repair; two ends it.
                repairs += 1
                if repairs > self.cfg.max_repairs:
                    stop_reason = f"model_error:{res.get('error') or 'unparseable'}"
                    break
                note = ("Your previous reply was not valid JSON matching the schema. "
                        "Reply with ONLY the JSON object.")
                self.emit("OBSERVATION", self.phase, "Model reply invalid; requesting repair.",
                          rationale=str(res.get("error"))[:160])
                continue

            thought = str(data.get("thought") or "").strip()
            if isinstance(data.get("hypotheses"), list):
                hypotheses = [h for h in data["hypotheses"] if isinstance(h, dict)][:12]
            hyp_line = "; ".join(f"{h.get('id','?')}:{h.get('status','open')}" for h in hypotheses[:4])
            self.emit("DECISION", self.phase, thought[:400] or "(reasoning)",
                      rationale=f"hypotheses: {hyp_line}" if hyp_line else "")

            # A model-asserted finding is a lead; only tool evidence makes it proven,
            # which the reflect step handles. Record the lead as a candidate.
            if isinstance(data.get("finding"), dict):
                if self._ingest_model_finding(data["finding"]):
                    candidates_added += 1

            if data.get("done") is True:
                stop_reason = str(data.get("stop_reason") or "model_done")[:120]
                break

            action = data.get("action")
            if not isinstance(action, dict) or not action.get("tool"):
                # No action and not done — a model quirk, not a dead end. Nudge
                # and let the step/wall-clock budget bound it.
                no_action_turns += 1
                if no_action_turns >= 5:
                    stop_reason = "no_actions"; break
                note = "You returned no action and did not finish. Choose a tool call or set done=true."
                step += 1
                continue

            tool = str(action.get("tool"))
            args = action.get("args") if isinstance(action.get("args"), dict) else {}
            rationale = str(action.get("rationale") or "")[:300]
            no_action_turns = 0

            # --- self-repair / validation (no execution yet) ---
            bad = self._validate_action(tool, args)
            if bad:
                repairs += 1
                if repairs > self.cfg.max_repairs:
                    stop_reason = "repair_exhausted"; break
                note = bad
                self.emit("OBSERVATION", self.phase, f"Rejected call to '{tool}': {bad}",
                          rationale="self-repair")
                continue
            repairs = 0

            canon = _canon(tool, args)
            if canon in executed or canon in dead_ends:
                note = (f"The call {tool}({json.dumps(args, default=str)[:120]}) was already tried "
                        "and is a dead end. Choose a different call or set done=true.")
                consecutive_dead += 1
                if consecutive_dead >= self.cfg.max_consecutive_dead_ends:
                    stop_reason = "repeated_dead_ends"; break
                step += 1
                continue

            # --- act ---
            self.emit("ACTION", self.phase, f"Executing {tool}", rationale=rationale, tool=tool)
            from .autonomous_engine import ToolAction  # local import avoids a cycle at import time
            result = self.executor.execute(ToolAction(tool, args, rationale=rationale))
            executed.add(canon)
            tools_used.add(tool)
            step += 1

            outcome, summary = self._classify_result(result)
            excerpt = self._result_excerpt(result.get("data")) if outcome == "ok" else None
            if outcome in ("skipped", "error", "empty"):
                dead_ends.add(canon)
                consecutive_dead += 1
            else:
                consecutive_dead = 0
                no_action_turns = 0
            history.append(_Step(step, tool, args, outcome, summary, excerpt))
            self.emit("OBSERVATION", self.phase, f"{tool} -> {outcome}: {summary}", tool=tool)

            # --- reflect: fold validator evidence into candidates (deterministic proof) ---
            if outcome == "ok":
                added = self._ingest_tool_findings(tool, result.get("data") or {})
                candidates_added += added
                # An auth/session change makes previous GET dead-ends stale:
                # allow the model to retry earlier requests authenticated.
                if self._action_changed_auth_state(tool, args, result.get("data")):
                    executed.clear()
                    dead_ends.clear()
                    consecutive_dead = 0
                    note = ("Authentication/session state changed; earlier requests may now "
                            "return different results and can be retried.")

            if consecutive_dead >= self.cfg.max_consecutive_dead_ends:
                stop_reason = "too_many_dead_ends"; break

        # Synthesis: the per-step loop reasons in prose and may never emit a
        # structured finding. This final pass makes the model declare every
        # CONFIRMED vulnerability, which we then back with the actual recorded
        # requests/responses from history — real evidence, so the engine's report
        # gate (confirmed + request/response/reproduction) can accept it.
        try:
            candidates_added += self._synthesize_findings(history, hypotheses, context)
        except Exception as exc:  # noqa: BLE001
            self.emit("OBSERVATION", self.phase, f"Finding synthesis failed: {exc}")

        self.emit("RESULT", self.phase,
                  f"Agentic loop finished after {step} step(s): {stop_reason}.",
                  rationale=f"{candidates_added} candidate(s) from reasoning + evidence")
        return {
            "ran": True, "steps": step, "stop_reason": stop_reason,
            "hypotheses": hypotheses, "candidates_added": candidates_added,
            "tools_used": sorted(tools_used),
            "actions": [self._step_view(s) for s in history],
        }

    # -- internals -------------------------------------------------------- #
    def _validate_action(self, tool: str, args: dict) -> str:
        if tool not in self.available_tools:
            names = ", ".join(sorted(self.available_tools))
            return f"unknown or unavailable tool. Choose one of: {names}."
        # Tools that accept URL input under several natural aliases should not
        # waste a repair turn because the model picked another alias.
        if tool == "js_analyze":
            if not (args.get("js_urls") or args.get("urls") or args.get("url")):
                return "'js_analyze' requires a non-empty 'js_urls' or 'urls' list."
            return ""
        if tool == "sqli_validate":
            if not (args.get("urls") or args.get("url") or args.get("targets")):
                return ("'sqli_validate' requires a 'urls' list of URLs with query "
                        "parameters (or a single 'url').")
            return ""
        if tool == "authz_boundary_check":
            if not (args.get("urls") or args.get("url") or args.get("routes")
                    or args.get("target")):
                return ("'authz_boundary_check' requires a 'urls' list of routes/objects "
                        "to test (or 'routes'/'url').")
            return ""
        hint = _ARG_HINTS.get(tool, {})
        if ("urls" in hint) and not args.get("urls"):
            return f"'{tool}' requires a non-empty 'urls' list."
        if ("url" in hint and "urls" not in hint) and not (args.get("url") or args.get("host") or args.get("target")):
            return f"'{tool}' requires a 'url'."
        return ""

    @staticmethod
    def _action_changed_auth_state(tool: str, args: dict, data: Any) -> bool:
        """True when the call likely established or rotated an auth session."""
        if tool not in ("http_get", "curl_replay", "http_probe"):
            return False
        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or args.get("target") or "").lower()
        auth_path = any(tok in url for tok in (
            "/login", "/signin", "/auth", "/session", "/token", "/logout"))
        if method not in ("GET", "HEAD") or auth_path:
            return True
        if isinstance(data, dict):
            hdrs = data.get("headers")
            if isinstance(hdrs, dict):
                for k in hdrs:
                    if str(k).lower() == "set-cookie":
                        return True
            # http_probe returns a list under "http".
            rows = data.get("http")
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict) and (
                            row.get("set_cookie") or row.get("cookies")):
                        return True
        return False

    @staticmethod
    def _evidence_supports_category(category: str, endpoint: str,
                                    req: str, resp: str,
                                    model_evidence: str = "") -> bool:
        """Category-vs-observation guard for synthesized findings.

        A model's final prose often promotes an ordinary 200 response into a
        vulnerability class it does not demonstrate. This delegates to
        :func:`recon.oracles.prove` — the single source of truth for "does the
        recorded evidence corroborate this class" — so the synthesis guard and
        the engine's reportability gate tighten and loosen together.

        ``model_evidence`` is accepted for signature compatibility but is
        intentionally NOT fed to the oracle: only the recorded request/response
        bytes may satisfy the class signature, never the model's own prose.
        ``validation_method`` is forced to the model-synthesis path so the
        oracle's trusted-validator shortcut cannot fire here.
        """
        cand = {
            "category": category or "",
            "endpoint": endpoint or "",
            "request_evidence": req or "",
            "response_evidence": resp or "",
            "validation_method": "model synthesis",
        }
        return bool(oracle_mod.prove(cand).get("proven"))

    @staticmethod
    def _classify_result(result: dict) -> tuple[str, str]:
        if result.get("skipped"):
            return "skipped", str(result.get("reason", "skipped"))[:200]
        if not result.get("ok"):
            return "error", str(result.get("error", "failed"))[:200]
        data = result.get("data")
        rows = (data or {}).get("findings") if isinstance(data, dict) else None
        if isinstance(data, dict):
            n = len(rows) if isinstance(rows, list) else 0
            keys = ", ".join(list(data.keys())[:6])
            summary = f"{n} finding(s); keys: {keys}" if n else f"keys: {keys}"
            if not data:
                return "empty", "no data"
            return "ok", summary[:220]
        return "ok", str(data)[:200]

    def _ingest_tool_findings(self, tool: str, data: dict) -> int:
        added = 0
        for cand in candidates_from_tool_result(tool, data, self.analyst._cid):
            self.memory.upsert_candidate(cand)
            if cand.get("state") != "false_positive":
                added += 1
                self.emit("RESULT", self.phase,
                          f"Evidence-backed candidate: {cand.get('category')} @ {cand.get('endpoint','')[:80]}",
                          tool=tool, evidence_ref=cand.get("id", ""))
        return added

    def _evidence_for(self, endpoint: str, history: list[_Step]) -> list[tuple[str, str]]:
        """Actual recorded request/response pairs for an endpoint, from history."""
        ep_path = urlparse(endpoint).path if "://" in endpoint else endpoint
        out: list[tuple[str, str]] = []
        for s in history:
            u = str(s.args.get("url") or s.args.get("target") or "")
            urls = s.args.get("urls") or s.args.get("js_urls") or []
            matched = bool(u and (u == endpoint or (ep_path and (ep_path in u or u in endpoint))))
            if not matched and isinstance(urls, list):
                for item in urls:
                    iu = str(item or "")
                    if iu and (iu == endpoint or (ep_path and (ep_path in iu or iu in endpoint))):
                        matched = True
                        u = iu
                        break
            if not matched:
                # Validator result rows carry their own url/endpoint.
                if isinstance(s.excerpt, dict):
                    for row in (s.excerpt.get("findings") or []):
                        if isinstance(row, dict) and (
                                str(row.get("url") or row.get("endpoint") or "") == endpoint):
                            matched = True
                            u = endpoint
                            break
            if not matched:
                continue
            if s.tool in ("http_get", "curl_replay", "http_probe"):
                req = f"{s.args.get('method', 'GET')} {u}"
                hdrs = s.args.get("headers")
                if isinstance(hdrs, dict) and hdrs:
                    req += " headers=" + json.dumps({k: (str(v)[:80]) for k, v in hdrs.items()})
                if s.args.get("body"):
                    req += " body=" + str(s.args.get("body"))[:200]
            else:
                req = f"{s.tool} {json.dumps(s.args, default=str)[:300]}"
            resp = ""
            if isinstance(s.excerpt, dict):
                status = s.excerpt.get("status")
                body = s.excerpt.get("body")
                if body is not None:
                    resp = (f"HTTP {status}: " if status is not None else "") + str(body)[:1200]
                    eh = s.excerpt.get("headers")
                    if isinstance(eh, dict) and eh:
                        resp += " headers=" + json.dumps(eh)[:400]
                elif s.excerpt.get("findings"):
                    resp = "findings=" + json.dumps(s.excerpt.get("findings"))[:900]
                elif s.excerpt.get("http"):
                    resp = json.dumps(s.excerpt.get("http"))[:900]
                else:
                    resp = json.dumps(s.excerpt, default=str)[:900]
            if not resp:
                resp = str(s.summary or "")[:500]
            out.append((req, resp))
        return out

    def _synthesize_findings(self, history: list[_Step], hypotheses: list[dict],
                             context: dict) -> int:
        if not history:
            return 0
        payload = {
            "target": context.get("target"),
            "history": [self._step_view(s) for s in history],
            "hypotheses": hypotheses,
        }
        res = self.chat_fn(
            SYNTH_SYSTEM, payload, role="planner",
            provider=self.ai_cfg.get("provider"), model=self._model_for("planner"),
            api_key=self.ai_cfg.get("api_key"), base_url=self.ai_cfg.get("base_url"),
            verify_tls=self.verify_tls, timeout=self.cfg.step_timeout_s,
            max_tokens=3500, required_keys=(),
        )
        self.memory.record_usage(res.get("usage"))
        if res.get("error"):
            self.emit("OBSERVATION", self.phase, f"Finding synthesis call error: {res.get('error')}")
        data = res.get("data")
        findings = (data.get("findings") if isinstance(data, dict) else data) or []
        base = str(context.get("base_url") or context.get("target") or "").strip().rstrip("/")
        if base and "://" not in base:
            base = "http://" + base
        added = 0
        for f in findings:
            if not isinstance(f, dict):
                continue
            cat = str(f.get("category") or "").strip()
            endpoint = str(f.get("endpoint") or "").strip()
            # The model usually writes endpoints as paths ("/users/v1/_debug");
            # make them absolute so they pass the engine's http(s) report gate.
            if endpoint and "://" not in endpoint and base:
                endpoint = base + "/" + endpoint.lstrip("/")
            if not cat or "://" not in endpoint:
                continue
            ev = self._evidence_for(endpoint, history)
            model_ev = str(f.get("evidence") or "")
            chosen = None
            for rq, rs in ev:
                if self._evidence_supports_category(cat, endpoint, rq, rs, model_ev):
                    chosen = (rq, rs)
                    break
            if chosen is None and ev:
                # Prefer the most substantive recorded response for this
                # endpoint, then require it to support the claimed class.
                chosen = max(ev, key=lambda pair: len(pair[1]))
                if not self._evidence_supports_category(cat, endpoint, chosen[0],
                                                        chosen[1], model_ev):
                    chosen = None
            if chosen is None:
                self.emit("OBSERVATION", self.phase,
                          f"Skipped unsupported synthesized finding: {cat} @ {endpoint[:70]}",
                          rationale="recorded responses do not demonstrate the claimed class")
                continue
            req, resp = chosen
            steps = [str(x) for x in (f.get("reproduction_steps") or []) if str(x).strip()]
            if len(steps) < 2:
                steps = [f"Send {req}", f"Observe recorded response: {resp[:180]}"]
            # "confirmed" only when the claim is backed by recorded response
            # evidence for that endpoint and the category matches that evidence.
            confirmed = (bool(req) and bool(resp)
                         and str(f.get("confidence")) == "confirmed"
                         and len(steps) >= 2)
            cid = self.analyst._cid(cat, endpoint, "")
            tag = wstg_mod.tag_for_category(cat) or {}
            self.memory.upsert_candidate({
                "id": cid, "category": cat, "title": f.get("title") or cat,
                "severity": (f.get("severity") or "high"),
                "confidence": "confirmed" if confirmed else "needs-validation",
                "state": "confirmed" if confirmed else "needs_manual_verification",
                "endpoint": endpoint, "parameter": f.get("parameter", ""),
                "method": str(f.get("method") or "GET"),
                "wstg": tag.get("wstg", ""), "cwe": tag.get("cwe", []),
                "validation_method": "agentic-exploit-chain",
                "evidence": validation_mod.redact(str(f.get("evidence") or resp)[:500]),
                "request_evidence": validation_mod.redact(req[:500]),
                "response_evidence": validation_mod.redact(resp[:800]),
                "reproduction_steps": steps[:8],
                "description": f.get("description", ""),
                "remediation": f.get("remediation", ""),
                "source": "agentic-synthesis",
            })
            added += 1
            self.emit("RESULT", self.phase,
                      f"Synthesized {'CONFIRMED' if confirmed else 'candidate'} finding: {cat} @ {endpoint[:70]}",
                      tool="synthesis", evidence_ref=cid)
        self.emit("OBSERVATION", self.phase,
                  f"Finding synthesis: model declared {len(findings)} finding(s), recorded {added} candidate(s).")
        return added

    def _ingest_model_finding(self, f: dict) -> bool:
        cat = str(f.get("category") or "").strip()
        endpoint = str(f.get("endpoint") or "").strip()
        evidence = str(f.get("evidence") or "").strip()
        if not cat or not evidence:
            return False
        confirmed = str(f.get("confidence")) == "confirmed"
        cid = self.analyst._cid(cat, endpoint, "")
        tag = wstg_mod.tag_for_category(cat) or {}
        self.memory.upsert_candidate({
            "id": cid, "category": cat, "title": f.get("title") or cat,
            "severity": (f.get("severity") or "medium"),
            # A model's "confirmed" is a lead, not machine proof: cap at
            # needs_manual_verification so only oracle-backed candidates are "proven".
            "confidence": "needs-validation",
            "state": "needs_manual_verification" if confirmed else "candidate",
            "endpoint": endpoint, "evidence": evidence[:400],
            "wstg": tag.get("wstg", ""), "cwe": tag.get("cwe", []),
            "why_suspicious": "hypothesis asserted by the reasoning model",
            "source": "agentic-reasoning",
        })
        return True

    def _trim_surface(self, context: dict) -> dict:
        """A compact view of the discovered surface for the prompt (token-bounded)."""
        out: dict[str, Any] = {}
        for key in ("base_url", "tech", "server", "title"):
            if context.get(key):
                out[key] = context[key]
        urls = context.get("urls") or []
        if urls:
            out["urls"] = urls[:40]
        params = context.get("params") or []
        if params:
            out["parameterized_urls"] = params[:40]
        cats = context.get("url_categories") or {}
        if cats:
            out["url_categories"] = {k: (v[:12] if isinstance(v, list) else v)
                                     for k, v in list(cats.items())[:8]}
        if context.get("openapi_routes"):
            out["openapi_routes"] = context["openapi_routes"][:50]
        if context.get("discovered_api_routes"):
            # Generic-convention routes confirmed to exist (status + type).
            out["discovered_api_routes"] = context["discovered_api_routes"][:50]
        if context.get("js_endpoints"):
            out["js_endpoints"] = context["js_endpoints"][:80]
        if context.get("unauthenticated_endpoints"):
            # 2xx JSON reachable with NO auth — inspect these first.
            out["unauthenticated_endpoints"] = context["unauthenticated_endpoints"][:30]
        if context.get("wstg_cases"):
            # OWASP WSTG test cases applicable to this surface — the checklist.
            out["wstg_cases"] = context["wstg_cases"]
        if context.get("learned_methodology"):
            # Methodology distilled from operator-supplied write-ups, auto-matched
            # to this target — reuse the parts that fit.
            out["learned_methodology"] = context["learned_methodology"]
        if context.get("prior_knowledge"):
            # What earlier runs of THIS project proved / ruled out — regression
            # check the confirmed spots, probe the vulnerable params, skip the FPs.
            out["prior_knowledge"] = context["prior_knowledge"]
        if context.get("server"):
            out["server"] = context["server"]
        if context.get("test_identities"):
            # Authorized lab accounts the loop may use to authenticate (e.g. POST
            # the login_url with these credentials; the session cookie then rides
            # on subsequent http_get calls via the shared session).
            out["test_identities"] = context["test_identities"][:4]
        return out

    def _result_excerpt(self, data: Any) -> Any:
        """A compact, redacted, token-bounded view of the ACTUAL result content so
        the model can reason over responses and evidence, not just key names."""
        if not isinstance(data, dict):
            return validation_mod.redact(str(data)[:600]) if data else None
        out: dict[str, Any] = {}
        body = data.get("body") or data.get("stdout")
        if body:
            out["body"] = validation_mod.redact(str(body)[:900])
        if data.get("status") is not None:
            out["status"] = data.get("status")
        if data.get("final_url"):
            out["final_url"] = str(data.get("final_url"))[:300]
        if data.get("redirect_blocked"):
            out["redirect_blocked"] = str(data.get("redirect_blocked"))[:200]
        headers = data.get("headers") if isinstance(data.get("headers"), dict) else {}
        keep_headers = {}
        for k, v in headers.items():
            lk = str(k).lower()
            if lk in ("location", "access-control-allow-origin",
                      "access-control-allow-credentials", "set-cookie",
                      "content-type", "www-authenticate", "allow"):
                keep_headers[str(k)] = validation_mod.redact(str(v)[:300])
        if keep_headers:
            out["headers"] = keep_headers
        if data.get("content_type"):
            out["content_type"] = data["content_type"]
        rows = data.get("findings")
        if isinstance(rows, list) and rows:
            out["findings"] = [
                {k: validation_mod.redact(str(r.get(k))[:160])
                 for k in ("title", "severity", "confidence", "url", "parameter", "evidence")
                 if r.get(k)}
                for r in rows[:5] if isinstance(r, dict)
            ]
        http = data.get("http")
        if isinstance(http, list) and http and isinstance(http[0], dict):
            h = http[0]
            out["http"] = {k: h.get(k) for k in ("status", "title", "server", "content_type") if h.get(k)}
            sh = h.get("security_headers") if isinstance(h.get("security_headers"), dict) else {}
            if sh.get("missing"):
                out["missing_security_headers"] = sh["missing"][:8]
        if isinstance(data.get("routes"), list):
            out["routes_count"] = len(data["routes"])
        if not out:
            for k, v in list(data.items())[:8]:
                out[k] = (f"[{len(v)} items]" if isinstance(v, (list, dict)) else str(v)[:80])
        return out

    @staticmethod
    def _step_view(s: _Step) -> dict:
        view = {"step": s.n, "tool": s.tool,
                "args": {k: (str(v)[:400]) for k, v in list(s.args.items())[:6]},
                "outcome": s.outcome, "summary": s.summary[:220]}
        if s.excerpt:
            view["result"] = s.excerpt
        return view
