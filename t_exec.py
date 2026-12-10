"""Tests for live command-execution visibility + cancellation (PROMPT 01).

Run:  python t_exec.py   (offline; spawns short python subprocesses)
Covers the ToolRunRecorder lifecycle, streaming stdout, subprocess-kill
cancellation, and run_tool integration (recorder + context) without Docker.
"""
import time

from recon import tools


def test_recorder():
    rec = tools.ToolRunRecorder()
    r = rec.start("httpx", ["httpx", "-silent", "-u", "x"])
    assert r["status"] == "running" and r["cmd"].startswith("httpx -silent"), r
    rec.live_stdout(r, "partial\n")
    assert r["stdout"] == "partial\n"
    rec.finish(r, 0, "line1\nline2\n", "", cancelled=False)
    assert r["status"] == "done" and r["lines"] == 2 and r["duration"] is not None
    r2 = rec.start("nuclei", ["nuclei"]); rec.finish(r2, 2, "", "boom")
    assert r2["status"] == "error"
    r3 = rec.start("gau", ["gau"]); rec.finish(r3, 130, "", "cancelled", cancelled=True)
    assert r3["status"] == "cancelled"
    exp = rec.export()
    assert len(exp) == 3 and all("_t0" not in e for e in exp), exp
    print("recorder: running -> done/error/cancelled; export strips internals OK")


def test_stream():
    seen = []
    rc, out, err = tools._sh(["python", "-c", "print('alpha'); print('beta')"],
                             timeout=20, on_output=lambda s: seen.append(s))
    assert rc == 0 and "alpha" in out and "beta" in out, (rc, out)
    assert seen, "on_output was never called"
    print("stream: stdout captured + on_output fired OK")


def test_cancel_kills_process():
    t0 = time.time()
    rc, out, err = tools._sh(["python", "-c", "import time; time.sleep(30)"],
                             timeout=60, cancel=lambda: True)
    dt = time.time() - t0
    assert rc == 130 and dt < 10, (rc, dt)
    print(f"cancel: 30s command killed in {dt:.1f}s with rc={rc} OK")


def test_run_tool_integration():
    rec = tools.ToolRunRecorder()
    orig_cr, orig_sh = tools.container_running, tools._sh
    tools.container_running = lambda: True

    def fake_sh(args, timeout=60, input_text=None, cancel=None, on_output=None):
        assert args[:4] == ["docker", "exec", "-i", tools.CONTAINER], args
        if on_output:
            on_output("hello.test\n")
        return 0, "hello.test\n", ""

    tools._sh = fake_sh
    try:
        tools.set_context(rec, lambda: False)
        out = tools.run_tool(["subfinder", "-d", "x"])
        tools.clear_context()
    finally:
        tools.container_running, tools._sh = orig_cr, orig_sh
    assert out["available"] and out["rc"] == 0, out
    exp = rec.export()
    assert len(exp) == 1 and exp[0]["tool"] == "subfinder" and exp[0]["status"] == "done", exp
    assert exp[0]["cmd"] == "subfinder -d x" and "hello.test" in exp[0]["stdout"]
    print("run_tool: registers command, streams stdout, marks done OK")


if __name__ == "__main__":
    print("live-exec + cancellation tests:")
    test_recorder()
    test_stream()
    test_cancel_kills_process()
    test_run_tool_integration()
    print("ALL PASSED")
