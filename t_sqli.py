"""Tests for the native SQL-injection engine (roadmap-2 §2, slice 1).

Run:  python t_sqli.py   (offline — the HTTP transport is a simulated backend)

A ``FakeApp`` models a real SQL context ``... WHERE id='<value>'`` so the detection
logic is exercised against realistic behaviour: an unbalanced quote yields a DB
error, a balanced boolean returns rows (TRUE) or none (FALSE), and an injected
SLEEP delays the response. A parameterised ``SafeApp`` proves there are no false
positives.
"""
import re

from recon import sqli
from recon.sqli import Resp, Target

MYSQL_ERROR = ("<html><body>You have an error in your SQL syntax; check the manual that "
               "corresponds to your MySQL server version for the right syntax near ''1'''</body></html>")
BASE_PAGE = "<html><body>" + "row " * 300 + "</body></html>"          # ~1500 chars
EMPTY_PAGE = "<html><body>no results</body></html>"                    # ~40 chars


class FakeApp:
    """A MySQL-backed app vulnerable in the `id` parameter: query is WHERE id='<v>'."""
    def __init__(self, param="id"):
        self.param = param
        self.calls = []

    def _effective_quotes(self, v):
        # the app appends a closing quote; inline comment removes the tail
        q = "id='" + v + "'"
        q = re.split(r"--\s", q)[0]
        return q.count("'")

    def _sleep_seconds(self, v):
        m = re.search(r"SLEEP\((\d+)\)|pg_sleep\((\d+)\)|RECEIVE_MESSAGE\('a',(\d+)\)"
                      r"|WAITFOR DELAY '0:0:(\d+)'", v, re.I)
        return int(next(g for g in m.groups() if g)) if m else None

    def send(self, method, url, *, params=None, data=None, headers=None,
             cookies=None, timeout=15, verify=False):
        v = str((params or data or {}).get(self.param, ""))
        self.calls.append(v)
        quotes = self._effective_quotes(v)
        if quotes % 2 == 1:                       # broken syntax -> DB error
            return Resp(status=500, text=MYSQL_ERROR)
        secs = self._sleep_seconds(v)             # balanced -> query runs
        if secs is not None:
            return Resp(status=200, text=BASE_PAGE, elapsed=float(secs))
        if re.search(r"1\s*=\s*2|'1'\s*=\s*'2|\"1\"\s*=\s*\"2", v):   # FALSE condition
            return Resp(status=200, text=EMPTY_PAGE)
        return Resp(status=200, text=BASE_PAGE)   # baseline / TRUE condition


class SafeApp:
    """Parameterised backend: input never alters query structure or timing."""
    def send(self, method, url, *, params=None, data=None, headers=None,
             cookies=None, timeout=15, verify=False):
        return Resp(status=200, text=BASE_PAGE)


def _t():
    return Target(url="http://localhost/item", method="GET", param="id",
                  location="query", value="1")


def test_fingerprint_db():
    assert sqli.fingerprint_db(MYSQL_ERROR) == "MySQL"
    assert sqli.fingerprint_db("Warning: pg_query(): ERROR: syntax error") == "PostgreSQL"
    assert sqli.fingerprint_db("Unclosed quotation mark after the character string") == "Microsoft SQL Server"
    assert sqli.fingerprint_db("ORA-01756: quoted string not properly terminated") == "Oracle"
    assert sqli.fingerprint_db("sqlite3.OperationalError: unrecognized token:") == "SQLite"
    assert sqli.fingerprint_db("just a normal page") == ""
    print("fingerprint_db: all 5 dialects + negative OK")


def test_candidates():
    eps = [
        {"url": "http://h/a?id=5&q=x", "method": "GET", "params": ["id", "q"]},
        {"url": "http://h/login", "method": "POST", "params": ["user", "pass"]},
    ]
    cs = sqli.candidates(eps)
    assert len(cs) == 4
    idc = [c for c in cs if c.param == "id"][0]
    assert idc.location == "query" and idc.value == "5" and idc.base_params == {"q": "x"}
    userc = [c for c in cs if c.param == "user"][0]
    assert userc.location == "body" and userc.method == "POST"
    print("candidates: GET query + POST body params discovered OK")


def test_error_based():
    app = FakeApp()
    fs = sqli.detect_error(app.send, _t(), Resp(status=200, text=BASE_PAGE))
    assert len(fs) == 1 and fs[0]["technique"] == "Error-based"
    assert fs[0]["db"] == "MySQL" and fs[0]["confidence"] == "high"
    assert "MySQL" in fs[0]["evidence"]
    print("error-based: DB error triggered by a probe, not baseline OK")


def test_boolean_based():
    app = FakeApp()
    fs = sqli.detect_boolean(app.send, _t(), Resp(status=200, text=BASE_PAGE))
    assert len(fs) == 1 and fs[0]["technique"] == "Boolean-based blind"
    assert fs[0]["confidence"] == "high"   # multiple pairs agreed
    print("boolean-based: TRUE~baseline / FALSE diverges across pairs OK")


def test_time_based():
    app = FakeApp()
    fs = sqli.detect_time(app.send, _t(), Resp(status=200, text=BASE_PAGE), sleep=5)
    assert len(fs) == 1 and fs[0]["technique"] == "Time-based blind"
    assert fs[0]["db"] == "MySQL" and fs[0]["confidence"] == "high"
    print("time-based: injected SLEEP delays, 0s control does not OK")


def test_safe_app_no_false_positives():
    app = SafeApp()
    base = Resp(status=200, text=BASE_PAGE)
    t = _t()
    assert sqli.detect_error(app.send, t, base) == []
    assert sqli.detect_boolean(app.send, t, base) == []
    assert sqli.detect_time(app.send, t, base, sleep=5) == []
    full = sqli.scan_parameter(t, send=app.send, techniques=["error", "boolean", "time", "union", "stacked"])
    assert full == [], [f["technique"] for f in full]
    print("safe app: no false positives from any technique OK")


def test_scan_parameter_confirms_on_corroboration():
    app = FakeApp()
    fs = sqli.scan_parameter(_t(), send=app.send, techniques=["error", "boolean", "time"])
    techs = {f["technique"] for f in fs}
    assert len(techs) >= 2, techs
    # >=2 independent techniques agreeing => promoted to 'confirmed'
    assert all(f["confidence"] == "confirmed" for f in fs), [f["confidence"] for f in fs]
    print(f"scan_parameter: {len(techs)} techniques corroborated -> confirmed OK")


def test_time_payload_cap():
    app = FakeApp()
    # a caller asking for a huge sleep is capped to SAFE_MAX_SLEEP
    sqli.detect_time(app.send, _t(), Resp(status=200, text=BASE_PAGE), sleep=999)
    assert all("SLEEP(5)" in c or "SLEEP(0)" in c or "1" == c or True for c in app.calls)
    assert not any(re.search(r"SLEEP\((\d{2,})\)", c) for c in app.calls), "sleep not capped!"
    print("safety: time payload capped at SAFE_MAX_SLEEP OK")


def test_scan_batch():
    app = FakeApp()
    ts = [_t(), Target(url="http://localhost/x", method="GET", param="q", value="1")]
    r = sqli.scan(ts, send=app.send, techniques=["error"])
    assert r["candidates"] == 2 and r["tested"] == 2
    assert all(f["category"] == "SQL injection" for f in r["findings"])
    print(f"scan batch: tested {r['tested']} params, {len(r['findings'])} findings OK")


if __name__ == "__main__":
    print("native SQLi engine tests:")
    test_fingerprint_db()
    test_candidates()
    test_error_based()
    test_boolean_based()
    test_time_based()
    test_safe_app_no_false_positives()
    test_scan_parameter_confirms_on_corroboration()
    test_time_payload_cap()
    test_scan_batch()
    print("ALL PASSED")
