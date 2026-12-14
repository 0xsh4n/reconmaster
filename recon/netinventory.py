"""Network asset inventory (roadmap-2 §1, slice 2).

Persists what network scans discover as one row per (project, IP): MAC, hostname,
reverse DNS, vendor, OS guess, open ports/services, first/last seen and the
discovery source. A re-scan updates the live state (ports, OS, last_seen) while
preserving first_seen, so the inventory accumulates across scans without losing
history. Allows listing, filtering and CSV export.

Follows the same per-call-connection + shared-lock pattern as recon/store.py and
recon/findings_store.py; secret values are never stored here (nmap output is
host/port/service metadata only).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from . import store


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    with store.LOCK, store.connect() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS network_assets (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id  INTEGER NOT NULL,
                ip          TEXT NOT NULL,
                mac         TEXT DEFAULT '',
                vendor      TEXT DEFAULT '',
                hostnames   TEXT DEFAULT '',
                os_guess    TEXT DEFAULT '',
                state       TEXT DEFAULT '',
                ports_json  TEXT DEFAULT '[]',
                services    TEXT DEFAULT '',
                source      TEXT DEFAULT '',
                scan_id     INTEGER,
                first_seen  TEXT,
                last_seen   TEXT,
                UNIQUE(project_id, ip)
            );
            CREATE INDEX IF NOT EXISTS idx_netassets_project ON network_assets(project_id);
            """
        )


def _port_summary(ports: list[dict]) -> str:
    bits = []
    for p in ports:
        svc = p.get("service") or ""
        prod = " ".join(x for x in (p.get("product", ""), p.get("version", "")) if x)
        label = f"{p.get('port')}/{p.get('proto', 'tcp')}"
        if svc:
            label += f" {svc}"
        if prod:
            label += f" ({prod})"
        bits.append(label)
    return ", ".join(bits)


def _host_ip(h: dict) -> str:
    return (h.get("ip") or h.get("ipv6") or "").strip()


def reconcile(project_id: int, hosts: list[dict], source: str = "nmap",
              scan_id: int | None = None) -> dict:
    """Upsert discovered hosts into the project inventory. Returns counts.

    Updates the live state (ports/services/OS/vendor/MAC/last_seen) for a known IP
    while keeping its original first_seen; inserts unknown IPs as new.
    """
    if not project_id:
        return {"added": 0, "updated": 0, "total": len([h for h in hosts if _host_ip(h)])}
    now = _now()
    added = updated = 0
    with store.LOCK, store.connect() as c:
        for h in hosts:
            ip = _host_ip(h)
            if not ip:
                continue
            ports = h.get("ports", []) or []
            row = {
                "mac": h.get("mac", "") or "",
                "vendor": h.get("vendor", "") or "",
                "hostnames": ", ".join(hn.get("name", "") for hn in h.get("hostnames", []) if hn.get("name")),
                "os_guess": (h.get("os", [{}])[0].get("name", "") if h.get("os") else ""),
                "state": h.get("state", "") or "",
                "ports_json": json.dumps(ports),
                "services": _port_summary(ports),
                "source": source, "scan_id": scan_id,
            }
            prev = c.execute(
                "SELECT id, first_seen FROM network_assets WHERE project_id=? AND ip=?",
                (project_id, ip)).fetchone()
            if prev:
                c.execute(
                    """UPDATE network_assets SET mac=?,vendor=?,hostnames=?,os_guess=?,state=?,
                       ports_json=?,services=?,source=?,scan_id=?,last_seen=?
                       WHERE id=?""",
                    (row["mac"], row["vendor"], row["hostnames"], row["os_guess"], row["state"],
                     row["ports_json"], row["services"], row["source"], row["scan_id"], now, prev["id"]))
                updated += 1
            else:
                c.execute(
                    """INSERT INTO network_assets(project_id,ip,mac,vendor,hostnames,os_guess,state,
                       ports_json,services,source,scan_id,first_seen,last_seen)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (project_id, ip, row["mac"], row["vendor"], row["hostnames"], row["os_guess"],
                     row["state"], row["ports_json"], row["services"], row["source"], row["scan_id"],
                     now, now))
                added += 1
    return {"added": added, "updated": updated, "total": added + updated}


def list_for_project(project_id: int) -> list[dict]:
    with store.LOCK, store.connect() as c:
        rows = c.execute(
            "SELECT * FROM network_assets WHERE project_id=? ORDER BY ip",
            (project_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["ports"] = json.loads(d.pop("ports_json") or "[]")
        except (ValueError, TypeError):
            d["ports"] = []
            d.pop("ports_json", None)
        out.append(d)
    return out


def csv_for_project(project_id: int) -> str:
    rows = list_for_project(project_id)
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    w.writerow(["IP", "MAC", "Vendor", "Hostnames", "OS Guess", "State",
                "Open Ports", "Services", "Source", "First Seen", "Last Seen"])
    for a in rows:
        w.writerow([a.get("ip", ""), a.get("mac", ""), a.get("vendor", ""),
                    a.get("hostnames", ""), a.get("os_guess", ""), a.get("state", ""),
                    len(a.get("ports", [])), a.get("services", ""), a.get("source", ""),
                    a.get("first_seen", ""), a.get("last_seen", "")])
    return buf.getvalue()
