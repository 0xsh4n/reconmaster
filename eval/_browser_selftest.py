"""Offline self-test for the Phase-4 browser capability:

    python -m eval._browser_selftest

No Playwright, no network, no model. Exercises the pure decision logic
(payloads, injection enumeration, sentinel-hit correlation, link shaping), the
honest "Playwright absent" degradation, the oracle's execution-confirmed XSS
proof, the agentic candidate shape, WSTG coverage resolution of the real
browser/OAST caps, and the real engine handlers (which return an honest
unavailable result when no browser binary is present).
"""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import browser_cap as bc  # noqa: E402
from recon import oracles as oracles_mod  # noqa: E402
from recon import wstg  # noqa: E402
from recon.react_brain import candidates_from_tool_result  # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def _in_scope(url: str) -> bool:
    return "127.0.0.1" in url or url.startswith("http://h/")


def run() -> int:
    # --- payloads -------------------------------------------------------
    pays = bc.xss_probe_payloads("TOK123")
    check("payloads all carry the token", all("TOK123" in p for p in pays))
    check("payloads all call the sentinel", all("__btxhit('TOK123')" in p for p in pays))
    check("payloads span contexts (>=5)", len(pays) >= 5)

    # --- injection enumeration -----------------------------------------
    url = "http://h/search?q=1&page=2"
    seq = iter(f"btx{i:02d}" for i in range(200))
    injs = bc.build_injections(url, params=["q"], token_fn=lambda: next(seq))
    check("injections produced", len(injs) > 0)
    check("injections capped", len(injs) <= bc._MAX_INJECTIONS)
    check("tokens unique", len({i["token"] for i in injs}) == len(injs))
    check("every test_url carries its sentinel token (survives url-encoding)",
          all(i["token"] in i["test_url"] for i in injs))
    check("a fragment injection is included",
          any(i["vector"] == "fragment" for i in injs))
    check("only existing/declared params injected (no fabricated 'url' param)",
          not any(i["vector"] == "param" and i["where"] == "url" for i in injs))
    # A generic reflected name present in the query IS targeted.
    injs2 = bc.build_injections("http://h/p?msg=hi", params=None,
                                token_fn=lambda: next(iter(["z"])))
    check("existing reflected param 'msg' targeted",
          any(i["where"] == "msg" for i in injs2))

    # --- SPA route extraction (surface SPA routes) ---------------------
    routes = bc.extract_routes([
        "http://127.0.0.1:8081/#/search?q=1",   # absolute href with hash route
        "#/track-result?id=5",                    # bare routerLink fragment
        "/administration",                        # bare client route
        "http://127.0.0.1:8081/rest/products",   # server path -> not a hash route
        "http://127.0.0.1:8081/#/search?q=2",    # dup route, diff query
        "https://out.test/#/x",                   # scope filtering is the caller's job
    ])
    check("extract_routes finds the hash route /search", "/search" in routes)
    check("extract_routes finds a bare routerLink route /track-result",
          "/track-result" in routes)
    check("extract_routes dedupes same route across different queries",
          routes.count("/search") == 1)
    check("extract_routes ignores pure server paths (no fragment)",
          "/rest/products" not in routes)

    # --- hash-route param injection (Juice-Shop-style #/search?q=) ------
    hseq = iter(f"hx{i:02d}" for i in range(200))
    hinjs = bc.build_injections("http://127.0.0.1:8081/#/search?q=1",
                                params=None, token_fn=lambda: next(hseq))
    hp = [i for i in hinjs if i["vector"] == "hash_param"]
    check("hash-route param 'q' inside the fragment is injected",
          any(i["where"] == "q" for i in hp))
    check("hash_param test_url keeps the client route and carries the token",
          all("#/search?q=" in i["test_url"] and i["token"] in i["test_url"] for i in hp))
    check("hash_param injection does not leak the payload into the server query",
          all("?q=1" not in i["test_url"].split("#", 1)[0] for i in hp))

    # --- sentinel-hit correlation --------------------------------------
    fired = [injs[0]["token"]]
    confirmed = bc.decide_dom_xss(injs, fired)
    check("one fired token -> one confirmed point", len(confirmed) == 1)
    check("confirmed carries the injection point",
          confirmed[0]["where"] == injs[0]["where"])
    check("no fired tokens -> no confirmation", bc.decide_dom_xss(injs, []) == [])
    check("unknown token -> no confirmation",
          bc.decide_dom_xss(injs, ["not-a-real-token"]) == [])

    # --- link shaping ---------------------------------------------------
    links = bc.shape_links(
        ["http://127.0.0.1/a", "http://127.0.0.1/a", "http://evil.test/x",
         "http://127.0.0.1/s.css", "javascript:alert(1)", "http://127.0.0.1/b"],
        _in_scope)
    check("links deduped + scope/ext filtered", links == ["http://127.0.0.1/a", "http://127.0.0.1/b"])

    # --- honest degradation when Playwright is absent -------------------
    avail = bc.playwright_available()
    check("playwright_available returns a bool", isinstance(avail, bool))
    if not avail:
        r = bc.render("http://127.0.0.1:1/x", in_scope=_in_scope)
        check("render reports unavailable honestly", r.get("available") is False and r.get("error"))
        d = bc.dom_xss_probe("http://h/search?q=1", in_scope=_in_scope)
        check("dom_xss_probe unavailable -> not confirmed, no FP",
              d.get("available") is False and d.get("dom_xss", {}).get("confirmed") is False)
        check("dom_xss_probe still reports what it would have tested",
              d.get("dom_xss", {}).get("tested", -1) >= 0)

    # --- oracle: execution-confirmed XSS is machine-checkable ----------
    cand_exec = {"category": "Cross-site scripting", "title": "DOM XSS via fragment",
                 "endpoint": "http://h/#x", "dom_xss_executed": True,
                 "validation_method": "dom_xss_probe sentinel execution"}
    v = oracles_mod.prove(cand_exec)
    check("oracle proves executed DOM-XSS", v["proven"] is True)
    check("oracle marks it machine-checkable", v["machine_checkable"] is True)
    check("oracle tier is 'measured' for execution", v["tier"] == "measured")
    # Reflection-only (no execution) must NOT be proven by the exec path; it falls
    # back to the reflection signature (absent here) -> unproven.
    cand_reflect = {"category": "Cross-site scripting", "title": "maybe xss",
                    "response_evidence": "the value appeared on the page",
                    "validation_method": "model synthesis"}
    check("oracle does NOT prove bare reflection prose",
          oracles_mod.prove(cand_reflect)["proven"] is False)
    # A dom_xss dict with confirmed hits also proves.
    cand_hits = {"category": "XSS", "title": "x", "endpoint": "http://h/?q=1",
                 "dom_xss": {"confirmed": True, "hits": [{"where": "q"}]}}
    check("oracle proves via dom_xss.confirmed dict", oracles_mod.prove(cand_hits)["proven"] is True)

    # --- agentic candidate shape ---------------------------------------
    cid = lambda cat, ep, extra: f"{cat}:{ep}:{extra}"  # noqa: E731
    data = {"url": "http://h/search?q=1",
            "dom_xss": {"confirmed": True, "tested": 6,
                        "hits": [{"vector": "param", "where": "q",
                                  "payload": "\"><img src=x onerror=window.__btxhit('t')>",
                                  "origin_url": "http://h/search?q=1"}]}}
    cands = candidates_from_tool_result("dom_xss_probe", data, cid)
    check("dom_xss_probe hit -> one candidate", len(cands) == 1)
    c0 = cands[0]
    check("candidate is confirmed XSS", c0["category"] == "Cross-site scripting"
          and c0["state"] == "confirmed")
    check("candidate carries the execution flag", c0.get("dom_xss_executed") is True)
    check("candidate has 2 reproduction steps", len(c0.get("reproduction_steps") or []) == 2)
    check("the candidate is oracle-proven (pipeline consistency)",
          oracles_mod.prove(c0)["proven"] is True)

    # --- WSTG coverage: real caps resolve the abstract tokens ----------
    cov_browser = wstg.coverage(["client"], exercised_caps=["browser_render"])
    s_browser = {i["id"]: i["status"] for i in cov_browser["items"]}
    check("browser_render covers a client-side browser case (CLNT-05)",
          s_browser.get("WSTG-CLNT-05") == "covered")
    cov_none = wstg.coverage(["client"], exercised_caps=["http_get"])
    s_none = {i["id"]: i["status"] for i in cov_none["items"]}
    check("without a browser cap, CLNT-05 is blocked (not fabricated)",
          s_none.get("WSTG-CLNT-05") == "blocked")
    cov_oob = wstg.coverage(["api"], exercised_caps=["oob_probe"])
    s_oob = {i["id"]: i["status"] for i in cov_oob["items"]}
    check("oob_probe resolves the SSRF OAST case (INJT-23 covered)",
          s_oob.get("WSTG-INJT-23") == "covered")

    # --- real engine handlers (honest unavailable, validates wiring) ----
    from recon.autonomous_engine import AutonomousExecutor

    class _Scope:
        def is_host_in_scope(self, url):
            return (_in_scope(url), "" if _in_scope(url) else "out of scope")

    class _Sess:
        class _Jar(list):
            pass
        cookies = _Jar()

    class _Exec:
        scope = _Scope()
        verify_ssl = False
        timeout = 8.0
        session = _Sess()
        _browser_headers = AutonomousExecutor._browser_headers

    rr = AutonomousExecutor._cap_browser_render(_Exec(), {"url": "http://127.0.0.1/x"})
    check("engine _cap_browser_render returns a dict with 'available'", "available" in rr)
    dd = AutonomousExecutor._cap_dom_xss_probe(_Exec(), {"url": "http://h/search?q=1"})
    check("engine _cap_dom_xss_probe returns a dom_xss result", "dom_xss" in dd)

    print(f"\nbrowser self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
