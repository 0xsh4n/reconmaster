"""Methodology store — the tool "learns" from every scan.

After each scan (and when the program stops) ReconMaster records which modules
actually produced results, what kinds of signals showed up (open ports, techs,
vuln-parameter classes), and updates a persisted **playbook**: an ordered,
yield-ranked methodology it can replay on the next target. Think of it as the
tool training itself on your engagements.

Stored as ``methodology.json`` next to the app so it survives restarts.
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "methodology.json"
_LOCK = threading.RLock()

# module key -> function deciding whether it "hit" (produced useful output)
def _nonempty(x):
    return bool(x)


YIELD_CHECKS = {
    "dns": lambda r: bool(r.get("dns", {}).get("records")),
    "whois": lambda r: bool(r.get("whois", {}).get("available")),
    "subdomains": lambda r: bool(r.get("subdomains", {}).get("subdomains")),
    "geo": lambda r: bool(r.get("asn_geo")),
    "ports": lambda r: any(r.get("ports", {}).values()),
    "http": lambda r: any(h.get("status") for h in r.get("http", [])),
    "tls": lambda r: bool(r.get("tls", {}).get("issuer")),
    "robots": lambda r: bool(r.get("robots", {}).get("disallowed")),
    "dorks": lambda r: bool(r.get("dorks")),
    "search": lambda r: bool(r.get("search", {}).get("total_results")),
    "url_intel": lambda r: bool(r.get("url_intel", {}).get("total")),
    "jsanalyze": lambda r: bool(r.get("jsanalyze", {}).get("secrets") or r.get("jsanalyze", {}).get("endpoints")),
    "oob": lambda r: bool(r.get("oob", {}).get("interactions")),
    "ai": lambda r: bool(r.get("ai", {}).get("markdown")),
}

_DEFAULT = {
    "version": 1,
    "created": None,
    "updated": None,
    "runs": 0,
    "module_stats": {},           # key -> {"runs": n, "hits": n}
    "signals": {                  # aggregated intel across targets
        "common_ports": {},
        "common_tech": {},
        "vuln_param_classes": {},
    },
    "targets": [],                # recent target log (capped)
    "playbook": [],               # generated, ordered methodology
}


def load() -> dict:
    with _LOCK:
        if PATH.exists():
            try:
                data = json.loads(PATH.read_text(encoding="utf-8"))
                for k, v in _DEFAULT.items():
                    data.setdefault(k, v if not isinstance(v, (dict, list)) else type(v)())
                return data
            except Exception:
                pass
        d = json.loads(json.dumps(_DEFAULT))
        d["created"] = _now()
        return d


def save(data: dict):
    with _LOCK:
        data["updated"] = _now()
        PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def record(results: dict):
    """Fold one finished scan into the methodology and persist it."""
    if not results:
        return
    with _LOCK:
        m = load()
        m["runs"] += 1
        enabled = results.get("modules", {})

        for key, check in YIELD_CHECKS.items():
            if not enabled.get(key, True) and key not in results:
                continue
            st = m["module_stats"].setdefault(key, {"runs": 0, "hits": 0})
            st["runs"] += 1
            try:
                if check(results):
                    st["hits"] += 1
            except Exception:
                pass

        # Aggregate signals
        cp = Counter(m["signals"]["common_ports"])
        for plist in results.get("ports", {}).values():
            for p in plist:
                cp[f"{p['port']}/{p['service']}"] += 1
        m["signals"]["common_ports"] = dict(cp.most_common(25))

        ct = Counter(m["signals"]["common_tech"])
        for h in results.get("http", []):
            for t in h.get("technologies", []):
                ct[t] += 1
        m["signals"]["common_tech"] = dict(ct.most_common(25))

        vc = Counter(m["signals"]["vuln_param_classes"])
        for bucket, urls in (results.get("url_intel", {}).get("categories", {}) or {}).items():
            vc[bucket] += len(urls)
        m["signals"]["vuln_param_classes"] = dict(vc.most_common())

        # Target log (capped)
        m["targets"].insert(0, {
            "target": results.get("target"),
            "kind": results.get("kind"),
            "when": _now(),
            "workflow": results.get("workflow"),
            "hits": [k for k, c in YIELD_CHECKS.items() if _safe(c, results)],
        })
        m["targets"] = m["targets"][:50]

        m["playbook"] = _build_playbook(m)
        save(m)


def _safe(check, results):
    try:
        return check(results)
    except Exception:
        return False


def _build_playbook(m: dict) -> list[dict]:
    """Rank modules by observed yield and emit an ordered methodology."""
    order = []
    for key, st in m["module_stats"].items():
        runs = st["runs"] or 1
        rate = round(st["hits"] / runs, 2)
        order.append((key, rate, st["hits"], st["runs"]))
    order.sort(key=lambda x: (-x[1], -x[3]))
    steps = []
    for i, (key, rate, hits, runs) in enumerate(order, 1):
        steps.append({
            "step": i, "module": key,
            "yield_rate": rate, "hits": hits, "runs": runs,
            "note": _note(key, rate),
        })
    return steps


def _note(key: str, rate: float) -> str:
    base = {
        "subdomains": "enumerate subdomains early — expands the whole surface",
        "url_intel": "pull historical URLs, then split into vuln-class buckets",
        "search": "run search-engine dorks to catch indexed exposures",
        "http": "fingerprint live hosts and flag missing security headers",
        "ports": "scan for exposed services beyond 80/443",
        "ai": "let the analyst rank findings and name next steps",
        "tls": "read the cert for SANs (more hostnames) and expiry",
        "dorks": "keep the dork catalogue handy for manual pivoting",
    }.get(key, "")
    conf = "high-yield here" if rate >= 0.6 else ("sometimes pays off" if rate >= 0.2 else "low yield so far")
    return f"{base} ({conf})" if base else conf


def recommend() -> dict:
    """What the tool has learned — for display and to seed new scans."""
    m = load()
    return {
        "runs": m["runs"],
        "playbook": m.get("playbook", []),
        "signals": m.get("signals", {}),
        "recent_targets": m.get("targets", [])[:10],
        "updated": m.get("updated"),
    }


def flush():
    """Called on program stop — ensure the latest state is on disk."""
    with _LOCK:
        m = load()
        m["playbook"] = _build_playbook(m)
        save(m)
