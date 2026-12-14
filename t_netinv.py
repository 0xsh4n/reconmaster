"""Tests for the network asset inventory (roadmap-2 §1, slice 2).

Run:  python t_netinv.py   (offline — uses a throwaway temp DB)
"""
import os
import pathlib
import tempfile

from recon import store

# Point the store at a throwaway DB BEFORE the inventory touches it.
_TMP = pathlib.Path(tempfile.gettempdir()) / f"t_netinv_{os.getpid()}.db"
if _TMP.exists():
    _TMP.unlink()
store.DB_PATH = _TMP

from recon import netinventory

PID = 1


def _hosts(v1=True):
    return [
        {"ip": "192.0.2.10", "mac": "00:11:22:33:44:55", "vendor": "Dell Inc.",
         "state": "up", "hostnames": [{"name": "a.example.test"}],
         "os": [{"name": "Linux 5.x", "accuracy": 95}],
         "ports": [{"port": 22, "proto": "tcp", "state": "open", "service": "ssh",
                    "product": "OpenSSH", "version": "7.4"}] + (
                   [{"port": 80, "proto": "tcp", "state": "open", "service": "http",
                     "product": "nginx", "version": "1.20"}] if v1 else [])},
    ]


def test_init_and_add():
    netinventory.init_db()
    r = netinventory.reconcile(PID, _hosts(), source="nmap", scan_id=7)
    assert r == {"added": 1, "updated": 0, "total": 1}, r
    rows = netinventory.list_for_project(PID)
    assert len(rows) == 1
    a = rows[0]
    assert a["ip"] == "192.0.2.10" and a["mac"] == "00:11:22:33:44:55"
    assert a["vendor"] == "Dell Inc." and a["os_guess"] == "Linux 5.x"
    assert a["hostnames"] == "a.example.test" and len(a["ports"]) == 2
    assert "22/tcp ssh" in a["services"] and "OpenSSH 7.4" in a["services"]
    print(f"add: 1 asset, {len(a['ports'])} ports, services summarized OK")


def test_update_preserves_first_seen():
    first = netinventory.list_for_project(PID)[0]["first_seen"]
    # Re-scan: same IP with FEWER ports (service closed) + a brand-new host.
    hosts = _hosts(v1=False) + [
        {"ip": "192.0.2.20", "state": "up", "ports": [
            {"port": 6379, "proto": "tcp", "state": "open", "service": "redis"}]}]
    r = netinventory.reconcile(PID, hosts, source="nmap")
    assert r == {"added": 1, "updated": 1, "total": 2}, r
    rows = {a["ip"]: a for a in netinventory.list_for_project(PID)}
    assert len(rows) == 2
    # updated host keeps first_seen, reflects the new (smaller) port set
    assert rows["192.0.2.10"]["first_seen"] == first
    assert len(rows["192.0.2.10"]["ports"]) == 1
    assert rows["192.0.2.20"]["services"].startswith("6379/tcp redis")
    print("update: first_seen preserved, live ports replaced, new host added OK")


def test_skips_and_scope():
    # a host with neither ip nor ipv6 is skipped; project 0 persists nothing
    r = netinventory.reconcile(PID, [{"hostnames": [{"name": "x"}], "ports": []}])
    assert r["added"] == 0 and r["updated"] == 0
    r0 = netinventory.reconcile(0, _hosts())
    assert r0 == {"added": 0, "updated": 0, "total": 1}
    assert not netinventory.list_for_project(999)   # unknown project -> empty
    print("guards: no-ip skipped, project 0 not persisted, empty project OK")


def test_csv():
    csv_text = netinventory.csv_for_project(PID)
    lines = csv_text.strip().splitlines()
    assert lines[0].startswith("IP,MAC,Vendor")
    assert any("192.0.2.10" in ln for ln in lines) and any("192.0.2.20" in ln for ln in lines)
    assert len(lines) == 3   # header + 2 assets
    print(f"csv: header + {len(lines) - 1} rows OK")


def _cleanup():
    for suf in ("", "-wal", "-shm"):
        p = pathlib.Path(str(_TMP) + suf)
        if p.exists():
            try: p.unlink()
            except OSError: pass


if __name__ == "__main__":
    print("network inventory tests:")
    try:
        test_init_and_add()
        test_update_preserves_first_seen()
        test_skips_and_scope()
        test_csv()
        print("ALL PASSED")
    finally:
        _cleanup()
