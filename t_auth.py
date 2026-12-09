"""Tests for the local auth + settings layer (PROMPT 03 + 02). Offline, isolated.

Run:  python t_auth.py
Isolates its own throwaway DB + encryption key so the real database is untouched.
Covers: password hashing, users, server-side sessions (raw token never stored),
lockout, encryption at rest, masked integrations, and the Flask auth gate
(401 / setup / CSRF / login / lockout / logout) via the test client.
"""
import pathlib
import sqlite3
import tempfile

_TMP = pathlib.Path(tempfile.mkdtemp())
from recon import store, secretbox  # noqa: E402

store.DB_PATH = _TMP / "t.db"
secretbox._KEY_PATH = _TMP / "instance" / "secret.key"
secretbox._FERNET = None

from recon import pwhash, accounts, appsettings  # noqa: E402


def test_units():
    store.init_db(); accounts.init_db(); appsettings.init_db()

    h = pwhash.hash_password("Sup3rSecret!")
    assert pwhash.verify_password(h, "Sup3rSecret!") and not pwhash.verify_password(h, "x")
    assert pwhash.strength_issues("short") and not pwhash.strength_issues("Abcdefg123")

    admin = accounts.create_user("admin", "Adm1nPassword", "admin")
    assert admin["role"] == "admin" and "pw_hash" not in admin
    assert accounts.verify_login("admin", "Adm1nPassword") and accounts.verify_login("admin", "no") is None

    raw, csrf = accounts.create_session(admin["id"], "127.0.0.1", "ua")
    s = accounts.get_session(raw)
    assert s and s["csrf"] == csrf
    con = sqlite3.connect(store.DB_PATH)
    assert all(raw not in r[0] for r in con.execute("SELECT token_hash FROM sessions")), "raw token stored!"
    accounts.revoke_session(raw); assert accounts.get_session(raw) is None

    for _ in range(5):
        accounts.register_failure("v")
    assert accounts.is_locked("v")[0]
    accounts.clear_failures("v"); assert not accounts.is_locked("v")[0]

    tok = secretbox.encrypt("sk-SECRET-123456")
    assert "SECRET" not in tok and secretbox.decrypt(tok) == "sk-SECRET-123456"
    appsettings.set_integration("deepseek", key="sk-KEY-9999")
    lst = appsettings.list_integrations()
    assert "KEY-9999" not in str(lst) and appsettings.get_key("deepseek") == "sk-KEY-9999"
    print("units: hashing, users, sessions, lockout, encryption, masked integrations OK")


def test_api():
    import app as appmod  # store.DB_PATH is read per-call, so the patch above applies
    app = appmod.create_app()
    c = app.test_client()
    csrf = None

    def h():
        return {"X-CSRF-Token": csrf} if csrf else {}

    # already has users from test_units -> not setup; must be unauthenticated 401
    assert c.get("/api/projects").status_code == 401
    assert c.get("/api/auth/status").get_json()["setup_required"] is False
    # login
    r = c.post("/api/auth/login", json={"username": "admin", "password": "Adm1nPassword"})
    assert r.status_code == 200, r.status_code
    csrf = r.get_json()["csrf"]
    assert c.get("/api/projects").status_code == 200
    # CSRF enforced
    assert c.post("/api/projects", json={"name": "p"}).status_code == 403
    assert c.post("/api/projects", json={"name": "p"}, headers=h()).status_code == 200
    # settings reachable, masked
    s = c.get("/api/settings").get_json()
    assert s["is_admin"] and all("key_enc" not in i for i in s["integrations"])
    # logout -> 401
    assert c.post("/api/auth/logout", headers=h()).status_code == 200
    assert c.get("/api/projects").status_code == 401
    # lockout
    accounts.clear_failures("admin")
    for _ in range(5):
        c.post("/api/auth/login", json={"username": "admin", "password": "bad"})
    assert c.post("/api/auth/login", json={"username": "admin", "password": "bad"}).status_code == 429
    print("api: 401 gate, login, CSRF, settings-masked, logout, lockout OK")


if __name__ == "__main__":
    print("auth + settings tests:")
    test_units()
    test_api()
    print("ALL PASSED")
