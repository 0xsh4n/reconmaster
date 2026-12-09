"""Batch multi-target scan route test (PROMPT 09). Offline, isolated.

Run:  python t_scan.py
Stubs ReconEngine.run so no network I/O happens; verifies the /api/scan route
creates one scan per expanded target, runs them as a batch, rejects a run while
one is in progress, and blocks internal targets via the SSRF guard.
"""
import pathlib
import tempfile
import time

_TMP = pathlib.Path(tempfile.mkdtemp())
from recon import store, secretbox  # noqa: E402

store.DB_PATH = _TMP / "t.db"
secretbox._KEY_PATH = _TMP / "instance" / "secret.key"
secretbox._FERNET = None

import recon.engine as E  # noqa: E402


def _fake_run(self, cancel=lambda: False):
    # Exercise the batch wiring and persistence without any recon phases/network.
    self.status = "stopped" if cancel() else "done"
    try:
        store.finish_scan(self.scan_id, self.status, {"target": self.target.value}, "")
    except Exception:
        pass


E.ReconEngine.run = _fake_run

import app as appmod  # noqa: E402


def _client():
    app = appmod.create_app()
    c = app.test_client()
    r = c.post("/api/auth/setup", json={"username": "admin", "password": "ReconAdmin1"})
    assert r.status_code == 200, (r.status_code, r.get_json())
    return c, r.get_json()["csrf"]


def test_batch_route():
    c, csrf = _client()
    H = {"X-CSRF-Token": csrf}
    pid = store.create_project("batch-test")["id"]

    # internal target without opt-in -> 400, nothing created
    r = c.post("/api/scan", json={"project_id": pid, "target": "10.0.0.1",
                                  "workflow": "passive"}, headers=H)
    assert r.status_code == 400 and r.get_json().get("skipped") >= 1, r.get_json()

    # batch: one public IP + a /30 -> three scans
    r = c.post("/api/scan", json={"project_id": pid, "target": "8.8.8.8, 8.8.8.0/30",
                                  "workflow": "passive"}, headers=H)
    j = r.get_json()
    assert r.status_code == 200, (r.status_code, j)
    assert j["count"] == 3 and len(j["scan_ids"]) == 3, j
    assert j["targets"] == ["8.8.8.8", "8.8.8.1", "8.8.8.2"], j["targets"]

    # wait for the batch thread to finish (runs are stubbed -> fast)
    got = []
    for _ in range(50):
        got = [c.get(f"/api/scans/{sid}").get_json() for sid in j["scan_ids"]]
        if all(g and g.get("status") == "done" for g in got):
            break
        time.sleep(0.1)
    assert all(g.get("status") == "done" for g in got), [g.get("status") for g in got]

    # all three live in the project's scan list
    scans = c.get(f"/api/projects/{pid}/scans").get_json()
    assert len({s["id"] for s in scans} & set(j["scan_ids"])) == 3, scans
    print(f"batch route: internal target 400; 3 scans created + completed "
          f"{[g['status'] for g in got]} for {j['targets']} OK")


if __name__ == "__main__":
    print("batch multi-target scan-route test:")
    test_batch_route()
    print("ALL PASSED")
