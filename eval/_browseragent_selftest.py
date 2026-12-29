"""Self-test for the AI browser launch/connect layer (recon.browser_agent).

Offline/deterministic — a FakePw stands in for Playwright, so no real browser or
network is needed. Proves the launch strategy chain (CDP → executable → channel
fallback to system Chrome/Edge → bundled), the actionable error when all fail,
env/config overrides, and preflight() for both the Playwright-absent and
working cases. This is the fix for "the AI browser won't launch/connect".

    python -m eval._browseragent_selftest
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import browser_agent as ba  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


class FakeBrowser:
    def __init__(self, label):
        self.label = label
        self.closed = False

    def close(self):
        self.closed = True


class FakeChromium:
    def __init__(self, *, launch_ok=None, cdp_ok=True):
        self.launch_ok = launch_ok or (lambda kw: True)
        self.cdp_ok = cdp_ok
        self.record = []

    def launch(self, **kw):
        self.record.append(kw.get("channel") or kw.get("executable_path") or "bundled")
        if self.launch_ok(kw):
            return FakeBrowser(self.record[-1])
        raise RuntimeError("Executable doesn't exist; run `playwright install`")

    def connect_over_cdp(self, url):
        self.record.append("cdp:" + url)
        if self.cdp_ok:
            return FakeBrowser("cdp")
        raise RuntimeError("connection refused")


class FakePw:
    def __init__(self, chromium):
        self.chromium = chromium

    def start(self):
        return self

    def stop(self):
        pass


# ════════════════════════════════════════════ CDP endpoint
ch = FakeChromium()
b, how = ba._launch_chromium(FakePw(ch), {"cdp_url": "http://127.0.0.1:9222"})
check(how.startswith("CDP") and ch.record == ["cdp:http://127.0.0.1:9222"], f"CDP connect used: {how}")

ch = FakeChromium(cdp_ok=False)
try:
    ba._launch_chromium(FakePw(ch), {"cdp_url": "http://127.0.0.1:9222"})
    check(False, "CDP failure should raise")
except ba.BrowserLaunchError as e:
    check("CDP endpoint" in str(e), "CDP failure gives a clear error")

# ════════════════════════════════════════════ executable_path override
ch = FakeChromium(launch_ok=lambda kw: bool(kw.get("executable_path")))
b, how = ba._launch_chromium(FakePw(ch), {"executable_path": r"C:\chrome.exe"})
check(how.startswith("executable"), f"executable_path used: {how}")

# ════════════════════════════════════════════ fallback chain to system Edge
ch = FakeChromium(launch_ok=lambda kw: kw.get("channel") == "msedge")
b, how = ba._launch_chromium(FakePw(ch), {})
check(how == "channel msedge", f"fell back to system Edge: {how}")
check(ch.record == ["bundled", "chrome", "msedge"], f"tried bundled→chrome→msedge in order: {ch.record}")

# ════════════════════════════════════════════ explicit channel override tries only that
ch = FakeChromium(launch_ok=lambda kw: True)
b, how = ba._launch_chromium(FakePw(ch), {"channel": "chrome"})
check(how == "channel chrome" and ch.record == ["chrome"], f"explicit channel only: {ch.record}")

# ════════════════════════════════════════════ everything fails → actionable error
ch = FakeChromium(launch_ok=lambda kw: False)
try:
    ba._launch_chromium(FakePw(ch), {})
    check(False, "all-fail should raise")
except ba.BrowserLaunchError as e:
    msg = str(e)
    check("playwright install chromium" in msg, "error tells how to install Chromium")
    check("Chrome" in msg or "Edge" in msg, "error mentions the system-browser fallback")

# ════════════════════════════════════════════ env override (CDP)
os.environ["RECONMASTER_BROWSER_CDP"] = "http://127.0.0.1:4444"
ch = FakeChromium()
b, how = ba._launch_chromium(FakePw(ch), {})
check(how == "CDP http://127.0.0.1:4444", f"env CDP honored: {how}")
del os.environ["RECONMASTER_BROWSER_CDP"]

# ════════════════════════════════════════════ preflight — Playwright absent
_orig = ba.sync_playwright
try:
    ba.sync_playwright = None
    pf = ba.preflight()
    check(pf["ok"] is False and pf["playwright"] is False, "preflight reports Playwright absent")
    check("playwright install chromium" in pf["hint"], "preflight hint says how to install")
finally:
    ba.sync_playwright = _orig

# ════════════════════════════════════════════ preflight — working
try:
    ba.sync_playwright = lambda: FakePw(FakeChromium(launch_ok=lambda kw: True))
    pf = ba.preflight()
    check(pf["ok"] is True and pf["how"] and pf["playwright"] is True, f"preflight ok: {pf}")
finally:
    ba.sync_playwright = _orig

print(f"browser-agent launch self-test PASS ({CHECKS} asserts)")
