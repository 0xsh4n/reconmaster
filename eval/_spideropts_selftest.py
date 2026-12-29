"""Self-test for operator master-spider discovery options.

Proves the launch-form toggles reach the crawler: an AutonomousExecutor built
with spider_options forwards them to spider_mod.run via _cap_spider, with the
right precedence (explicit ToolAction args > operator options > profile default).
spider_mod.run and the auth-crawl augment are stubbed, so no network.

    python -m eval._spideropts_selftest
"""

from __future__ import annotations

import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import autonomous_engine as ae  # noqa: E402
from recon import spider as spider_mod  # noqa: E402
from recon import tools as tools_mod  # noqa: E402
from recon.traffic import TrafficRecorder  # noqa: E402
from recon.utils import parse_targets  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def make_executor(profile, spider_options):
    targets = parse_targets("http://localhost/", allow_private=True)["targets"]
    scope = ae.ScopeGuard(targets, profile=profile, allow_private=True)
    ex = ae.AutonomousExecutor(scope, TrafficRecorder(), tools_mod.ToolRunRecorder(),
                               spider_options=spider_options)
    ex._augment_with_auth_crawl = lambda report, args: None  # no network
    return ex


def run_cap(ex, args):
    captured = {}

    def fake_run(seeds, **kw):
        captured.update(kw)
        captured["seeds"] = seeds
        return {"urls": [], "forms": [], "js_files": []}

    orig = spider_mod.run
    spider_mod.run = fake_run
    try:
        ex._cap_spider(dict(args, seeds=["http://localhost/"]))
    finally:
        spider_mod.run = orig
    return captured


# the executor stores operator options
ex = make_executor("active_controlled", {"probe_common": False, "discover_sitemap": False})
check(ex.spider_options == {"probe_common": False, "discover_sitemap": False}, "executor stores spider_options")

# operator options override the profile default
kw = run_cap(ex, {})
check(kw["probe_common"] is False, "operator probe_common=False overrides active-profile default")
check(kw["discover_sitemap"] is False, "operator discover_sitemap=False honored")
check(kw["parse_api_docs"] is True, "unset option keeps its default (api docs on)")

# default (no operator options): probe_common follows the profile
ex_active = make_executor("active_controlled", {})
check(run_cap(ex_active, {})["probe_common"] is True, "active profile defaults probe_common on")
ex_passive = make_executor("passive", {})
check(run_cap(ex_passive, {})["probe_common"] is False, "passive profile defaults probe_common off")

# explicit ToolAction args beat operator options
ex2 = make_executor("passive", {"probe_common": False})
check(run_cap(ex2, {"probe_common": True})["probe_common"] is True, "explicit arg beats operator option")

# per-template cap: operator value flows, floored at 1
check(run_cap(make_executor("passive", {"max_per_template": 7}), {})["max_per_template"] == 7, "operator max_per_template flows")
check(run_cap(make_executor("passive", {}), {})["max_per_template"] == 3, "max_per_template default 3")

print(f"spider-options self-test PASS ({CHECKS} asserts)")
