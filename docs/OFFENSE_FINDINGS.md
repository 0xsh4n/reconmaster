# Bountrex Offensive-Mode Findings — Local Lab Report

**Run date:** 2026-12-23
**Scope:** local, deliberately vulnerable mock application + mock mail.tm inbox, both
served over real HTTP on `127.0.0.1` by `eval/_offense_demo.py`. **No live or
third-party target was tested.** No CVE or zero-day is claimed; these are
demonstrated logic flaws in the mock lab fixture, used to prove the product's
detection and autonomous-account workflow end to end.

**Raw evidence:** [`docs/offense-demo-results.json`](offense-demo-results.json)
**Reproduce:** `venv\Scripts\python.exe -m eval._offense_demo`
**Unit/regression proof:** `venv\Scripts\python.exe -m eval._offense_selftest` (64 checks)

---

## Summary

| ID | Severity | CWE | Subtype | Endpoint | Finding |
|---|---|---|---|---|---|
| F-01 | Critical | CWE-287 | `missing_or_null` | `POST /api/v1/verify/empty` | Empty / omitted / null code verifies the account |
| F-02 | Critical | CWE-20 | `type_confusion` | `POST /api/v1/verify/nosql` | Boolean, number, array, object and NoSQL operator values bypass the check |
| F-03 | Critical | CWE-287 | `default_code` | `POST /api/v1/verify/default` | Static default codes (`000000`, `111111`, `222222`, `123456`) accepted |
| F-04 | Critical | CWE-200 | `leaked_otp` | `POST /api/v1/verify/leak` | Error response discloses the real OTP (`918273`) |
| F-05 | Critical | CWE-287 | `arbitrary_code` | `POST /api/v1/verify/any` | Any random invalid code is accepted |
| F-06 | Critical | CWE-307 | `bruteforced` | `POST /api/v1/verify/unthrottled` | 4-digit OTP recovered in 43 attempts; no throttling |
| F-07 | Critical | CWE-287 | `cross_account_reuse` | `POST /api/v1/verify/replay` | OTP issued for one email is accepted for another account |
| F-08 | High | CWE-287 | `replay` | `POST /api/v1/verify/replay` | OTP remains valid after successful use |
| F-09 | High | CWE-287 | `skip_verification` | `GET /api/v1/dashboard` | Protected page reachable directly without completing verification |

**Detector totals from the recorded run:** 9 endpoints exercised (8 vulnerable +
1 hardened control), 9 consolidated findings, all with request/response evidence,
CWE, severity and reproduction steps. 134 requests logged by the mock app.
Per-run random values (temporary inbox addresses, OTPs, verification tokens,
arbitrary-code probe values) are recorded verbatim in `docs/offense-demo-results.json`.

**False-positive control:** the hardened verifier `POST /api/v1/verify/secure`
received 14 probes (control rejection, bypass variants, burst) and produced
**0 findings**; the burst was stopped by the mock's HTTP 429 rate limit after 12
bad attempts. Bypass verdicts require an explicit success response against an
endpoint whose control request was rejected, so the clean endpoint was not
flagged.

---

## Autonomous account-creation demonstration (passed)

The real `recon.offense` signup/inbox pipeline ran over real HTTP against the
mock app (`POST /api/signup`) and mock `mail.tm` API:

1. `generate_identity()` created a plausible name/username with an 18-character
   random password. The module's default signup email is
   **`mrshan@bugcrowdninja.com`**; for the automatic inbox flow the generated
   disposable address replaces it.
2. `provision_inbox("mail.tm", base_url=<mock>)` created a random mailbox
   (`btx…@mock.test`), obtained a bearer token, and was wired into the identity.
3. Signup returned **HTTP 201** and the mock app delivered the verification
   email to the mock inbox.
4. `inbox.wait_for_verification(...)` polled `/messages`, fetched the full
   message, and extracted the OTP plus verification link (the current run's
   random values are in `docs/offense-demo-results.json`).
5. OTP submission to `POST /api/verify` returned **HTTP 200**
   `{"verified": true, "message": "Account verified"}`; the extracted link
   returned **HTTP 200**.
6. `inbox.close()` issued the provider cleanup DELETE (recorded by the mock
   inbox).

This proves the automated signup → disposable-inbox → OTP/link extraction →
verification path works, using the same code paths the browser agent and
engine `otp_bypass` capability call.

---

## Main engine live harness demonstration (passed)

The harness is attached directly to `recon/autonomous_engine.py` and runs in
`TARGETED_VULN_TESTING` before OTP-bypass testing:

- `AutonomousExecutor._cap_account_signup` is a registered `account_signup`
  capability. It generates an identity, optionally provisions a disposable
  inbox, reads the signup page, carries hidden CSRF fields, submits the form or
  JSON API, extracts the verification OTP/link from the inbox, and completes
  OTP or link verification. It never returns the password.
- `AutonomousEngine._run_account_harness` discovers signup endpoints from
  forms, parameters, OpenAPI, imported endpoints and traffic. When none were
  discovered it probes bounded common signup paths (`/signup`, `/register`,
  `/api/signup`, …) and parses real signup forms; this fallback runs through
  the same scope-aware HTTP session.
- Harvested OTPs and account metadata are stored on the engine and synced to
  the executor, then fed into the `otp_bypass` collector (valid code, account
  email, cross-account second identity and optional bounded brute force).
- Signup options are threaded from the UI/API through
  `recon/autonomous_routes.py` and persisted secret-free for durable launches
  (the password is stripped from the stored spec).

In the recorded demo run, with **no pre-seeded spider form** and
`inbox_provider="mail.tm"`, the engine probed `GET /signup`, parsed the
`csrf`/`name`/`email`/`password` form, submitted the generated identity as
URL-encoded form data (**HTTP 201**), read the mock inbox, extracted the OTP,
followed the verification link (**HTTP 200**), stored the harvested OTP under
both the verify-URL key and `*`, synced it to `executor.harvested_otp`, and
recorded the `account_signup` evidence
(`POST /signup -> HTTP 201; verification ok (link)`). The engine's configured
default email remains `mrshan@bugcrowdninja.com`; the demo enables a disposable
inbox, so the actual signup address is the generated `btx…@mock.test` mailbox.
Raw fields are in `flows.engine_live_harness` in the JSON artifact.

---

## Confirmed findings

All requests below were sent by `recon/otp_bypass.py::test_verification` to the
mock app over `http://127.0.0.1:<port>`; exact strings are in the JSON artifact.
Ports vary per run.

### F-01 — Verification accepts omitted / empty / null code — Critical (CWE-287)

- **Endpoint:** `POST /api/v1/verify/empty`
- **Observed:** Omitting the `code` field returned `HTTP 200 {"verified": true}`.
  Accepted values: omitted, `null` (JSON null), `""`, `"    "`, `"null"`,
  `"undefined"`.
- **Evidence:** `POST .../api/v1/verify/empty (field code=<omitted>)` →
  `HTTP 200: {"verified": true}`.
- **Why it matters:** Any account whose verification endpoint treats a missing
  or null code as "nothing to check" can be verified without access to the
  mailbox.
- **Fix:** Require a non-empty string code matching the server-side record;
  reject missing/null/non-string types before comparison.

### F-02 — Type confusion / NoSQL operator values bypass verification — Critical (CWE-20)

- **Endpoint:** `POST /api/v1/verify/nosql`
- **Observed:** `true`, `false`, `0`, `[]`, `["000000"]`, `{}`, `{"$ne": null}`
  and `{"$gt": ""}` all returned `HTTP 200 {"verified": true}`.
- **Evidence:** `POST .../api/v1/verify/nosql (field code=true)` →
  `HTTP 200: {"verified": true}`; all 8 accepted values recorded in
  `accepted_values`.
- **Why it matters:** Untyped JSON bodies flowing into string comparisons or
  database queries can let booleans/operators satisfy a lookup
  (`find_one({code: {$ne: null}})`) and verify arbitrary accounts.
- **Fix:** Enforce `typeof code === "string"` and a strict digit format; never
  pass raw request objects into query filters.

### F-03 — Static default codes accepted — Critical (CWE-287)

- **Endpoint:** `POST /api/v1/verify/default`
- **Observed:** `"000000"`, `"111111"`, `"222222"`, `"123456"` each returned
  `HTTP 200 {"verified": true}`.
- **Evidence:** `POST .../api/v1/verify/default (field code='000000')` →
  `HTTP 200: {"verified": true}`.
- **Why it matters:** Predictable default OTPs defeat the possession factor.
- **Fix:** Generate cryptographically random per-account codes, expire them,
  and reject known placeholder sequences.

### F-04 — OTP disclosed in verification error response — Critical (CWE-200)

- **Endpoint:** `POST /api/v1/verify/leak`
- **Observed:** An invalid code triggered `HTTP 400` with body
  `{"error": "Invalid code. Your verification code is 918273"}` — the detector
  extracted OTP `918273` from the error body.
- **Evidence:** `POST .../api/v1/verify/leak (field code='442325')` →
  `HTTP 400 ... {"error": "Invalid code. Your verification code is 918273"}`.
- **Why it matters:** Debug-style responses hand the valid OTP to any
  unauthenticated caller, removing the email factor entirely.
- **Fix:** Return a generic rejection; never echo server-side codes, stacks, or
  state in error responses.

### F-05 — Endpoint accepts any code — Critical (CWE-287)

- **Endpoint:** `POST /api/v1/verify/any`
- **Observed:** An arbitrary invalid code (random per run; exact value in JSON
  under `accepted_values`) returned `HTTP 200 {"verified": true}`; the
  detector's control-success branch flagged it as arbitrary-code acceptance.
- **Evidence:** `POST .../api/v1/verify/any (field code='120164')` →
  `HTTP 200: {"verified": true}`.
- **Why it matters:** The verification comparison is effectively absent.
- **Fix:** Compare against a server-side, single-use, expiring code bound to
  the account and fail closed.

### F-06 — 4-digit OTP brute-forced in 43 attempts (no throttling) — Critical (CWE-307)

- **Endpoint:** `POST /api/v1/verify/unthrottled`
- **Observed:** The detector enumerated numeric candidates from `0000` and
  recovered the correct code `0042` on attempt 43; the endpoint returned no
  429/Retry-After/lockout.
- **Evidence:** `POST .../api/v1/verify/unthrottled x43 numeric candidates` →
  successful code `0042` returned `HTTP 200 {"verified": true}`.
- **Why it matters:** Short numeric OTPs without limits collapse to a few dozen
  requests.
- **Fix:** Use ≥6–8 digit codes, cap attempts per account/session/IP, add
  exponential backoff/lockout, and monitor failed verification bursts.

### F-07 — OTP accepted across accounts (not bound to session/account) — Critical (CWE-287)

- **Endpoint:** `POST /api/v1/verify/replay`
- **Observed:** Valid code `482913` issued for `owner@app.mock` was accepted
  for a second identity (`victim2@app.mock`), returning
  `HTTP 200 {"verified": true, "message": "Account verified"}`.
- **Evidence:** `POST .../api/v1/verify/replay (second session, code=482913)` →
  `HTTP 200: {"verified": true, "message": "Account verified"}`.
- **Why it matters:** A code obtained for one account verifies another,
  enabling cross-account takeover if OTPs are not keyed by account.
- **Fix:** Look up the pending verification by the authenticated session /
  account, not by code alone; invalidate on mismatch.

### F-08 — OTP replay after successful verification — High (CWE-287)

- **Endpoint:** `POST /api/v1/verify/replay`
- **Observed:** After `482913` succeeded once, the same code succeeded a second
  time with `HTTP 200`.
- **Evidence:** `POST .../api/v1/verify/replay replay (code=482913)` →
  `HTTP 200: {"verified": true, "message": "Account verified"}`.
- **Why it matters:** Reusable OTPs widen the window for replay from logs,
  proxies, or shared devices.
- **Fix:** Consume and delete the OTP atomically on first success; reject any
  later use with a single "already verified/used" response.

### F-09 — Direct navigation skips the verification step — High (CWE-287)

- **Endpoint:** `GET /api/v1/dashboard`
- **Observed:** With no completed verification, `GET .../api/v1/dashboard`
  returned `HTTP 200` with
  `<html><body><h1>Dashboard</h1><p>Welcome, operator.</p></body></html>`.
- **Evidence:** `GET .../api/v1/dashboard with the unverified session` →
  `HTTP 200` page containing the protected dashboard content.
- **Why it matters:** If the post-signup gate is only enforced by redirecting
  the UI, unverified users can reach protected functionality by URL.
- **Fix:** Enforce a server-side `email_verified`/`otp_passed` claim on every
  protected route and API; redirect/reject unverified sessions with 401/403.
  The detector explicitly ignored a guarded variant returning "Please verify
  your email" in its selftest, so it does not flag a properly gated page.

---

## Limitations and honesty notes

- **Lab-only proof.** The target application and inbox are mock HTTP services
  started inside `eval/_offense_demo.py`; findings F-01–F-09 describe that
  fixture, not a live product. No real CVE, zero-day, or third-party
  vulnerability was discovered or is claimed.
- **Inbox provider.** The `mail.tm` API shape was mocked locally so the run is
  deterministic and offline. Real provider credentials/availability were not
  exercised in this session. `mail.gw` and Guerrilla Mail implementations were
  covered by mocked unit tests in `eval/_offense_selftest.py`. The engine
  default email `mrshan@bugcrowdninja.com` only receives verification mail if
  Bugcrowd forwarding is reachable to the operator's mailbox; for hands-free
  auto-verification the `auto_inbox` option provisions a disposable inbox
  through `mail.tm` / `mail.gw` / Guerrilla Mail (network and provider
  availability required). No live third-party target was contacted.
- **Docker unavailable.** The container-based lab (`eval.harness`) could not be
  started in this environment, so the live vulnerable-target benchmark was not
  re-run; this demo uses local Python HTTP servers instead.
- **Brute force is bounded and opt-in.** Only the deliberately unthrottled
  fixture was enumerated (cap 200 candidates; code found at 43). Production
  runs remain bounded by `max_bruteforce` and abort on throttling.
- **Heuristic detection.** Success/rejection classification is response-based
  (status + wording). It requires a rejected control request before a bypass is
  reported, and treats ambiguous 200 re-render pages as non-success; as with
  any heuristic, manual reproduction is required before acting on a finding.
- **Unrestricted mode is hard-wired.** `recon/offense.py::unrestricted()`
  always returns `True`; the legacy scope/denylist behaviour cannot be
  re-enabled (the old `BOUNTREX_RESTRICTED` environment variable is ignored).
  Full regression suite remains available via the existing `eval._*_selftest`
  modules.
