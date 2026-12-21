"""Offline OAST listener self-test:  python -m eval._oast_selftest

Starts the real in-process HTTP canary, drives a loopback callback (standing in
for a target's server-side fetch), and proves the interaction is recorded,
correlated to its token, and seen as an oracle OOB proof. No Docker, no model.
"""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import oast, oracles  # noqa: E402

_n = 0


def check(label: str, cond: bool) -> None:
    global _n
    _n += 1
    if not cond:
        raise AssertionError(f"FAIL: {label}")


def run() -> int:
    lis = oast.OASTListener().start()
    try:
        check("listener started on a port", lis.started and lis.port > 0)
        token, url = lis.mint(label="ssrf:url-param")
        check("payload url carries the token", token in url and url.startswith("http://127.0.0.1:"))

        # No interaction yet.
        check("no hits before callback", lis.poll([token], wait=0.0) == [])

        # Simulate the target's blind server-side fetch of our canary URL.
        with urllib.request.urlopen(url, timeout=5) as r:
            r.read()

        hits = lis.poll([token], wait=3.0)
        check("exactly one hit recorded", len(hits) == 1)
        check("hit correlated to the token", hits[0]["token"] == token)
        check("hit records the method", hits[0]["method"] == "GET")

        # correlate() maps the interaction back to the injection descriptor.
        targets = [{"marker": token, "vector": "param", "param": "url",
                    "origin_url": "http://target/fetch?url=1"}]
        corr = oast.correlate(targets, lis.hits())
        check("correlate matches the descriptor", len(corr) == 1 and corr[0]["where"] == "url")

        # An OAST hit is the strongest oracle proof tier for a blind class.
        cand = {"category": "Server-side request forgery",
                "oob": {"hits": corr}, "endpoint": "http://target/fetch?url=1"}
        v = oracles.prove(cand)
        check("oracle: OOB hit -> proven (tier oob)", v["proven"] and v["tier"] == "oob")

        # Full chain: a hit becomes a confirmed, oracle-proven SSRF candidate.
        from recon import react_brain  # noqa: E402
        cands = react_brain.candidates_from_tool_result(
            "oob_probe", {"oob": {"confirmed": True, "hits": corr}},
            lambda a, b, c: "cid-ssrf")
        check("oob_probe -> one SSRF candidate", len(cands) == 1)
        sc = cands[0]
        check("candidate is confirmed SSRF", sc["category"] == "Server-side request forgery"
              and sc["state"] == "confirmed" and sc.get("oob_confirmed") is True)
        check("candidate oracle-proven (oob)", oracles.prove(sc)["tier"] == "oob")
        check("candidate carries reproduction steps", len(sc.get("reproduction_steps") or []) >= 2)

        # A blind SSRF with NO interaction stays unproven.
        v2 = oracles.prove({"category": "Server-side request forgery",
                            "evidence": "the url param may fetch remote content"})
        check("oracle: blind SSRF w/o hit -> NOT proven", not v2["proven"])

        # Unknown-token callback is recorded but correlates to nothing.
        _, url2 = lis.mint()
        with urllib.request.urlopen(f"http://127.0.0.1:{lis.port}/unmatched-xyz", timeout=5) as r:
            r.read()
        check("stray callback has no token", any(i["token"] is None for i in lis.hits()))
    finally:
        lis.stop()
    check("listener stopped", not lis.started)

    print(f"oast self-test PASS ({_n} asserts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
