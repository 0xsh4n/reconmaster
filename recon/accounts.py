"""Local accounts, server-side sessions and audit log (PROMPT 03).

* Passwords hashed with Argon2id / scrypt ([[pwhash]]).
* Sessions are server-side: a random token is given to the browser in an
  HTTP-only cookie, and only its SHA-256 is stored, so a DB read cannot resurrect
  a live session. Each session carries its own CSRF token and a rolling idle
  expiry. Logging in always mints a NEW session (fixation-safe).
* Failed logins are rate-limited with a progressive lockout (in-memory, per
  process) and every security-relevant event is written to ``auth_events``.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
from datetime import datetime, timedelta

from . import pwhash, store

SESSION_TTL_HOURS = 12
_COOKIE = "rm_session"

# ----------------------------------------------------------------- lockout
_MAX_FAIL = 5
_WINDOW = 900          # 15 min sliding window
_fail_lock = threading.RLock()
_failures: dict[str, list[float]] = {}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def init_db():
    with store.LOCK, store.connect() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT NOT NULL UNIQUE,
                pw_hash     TEXT NOT NULL,
                role        TEXT NOT NULL DEFAULT 'user',
                disabled    INTEGER NOT NULL DEFAULT 0,
                created     TEXT NOT NULL,
                pw_changed  TEXT
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash  TEXT PRIMARY KEY,
                user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf        TEXT NOT NULL,
                created     TEXT NOT NULL,
                last_seen   TEXT NOT NULL,
                expires     TEXT NOT NULL,
                ip          TEXT,
                user_agent  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS auth_events (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        TEXT NOT NULL,
                event     TEXT NOT NULL,
                username  TEXT,
                user_id   INTEGER,
                ip        TEXT,
                detail    TEXT DEFAULT ''
            );
            """
        )


# ------------------------------------------------------------------- audit
def log_event(event: str, username: str = None, user_id: int = None,
              ip: str = None, detail: str = ""):
    try:
        with store.LOCK, store.connect() as c:
            c.execute("INSERT INTO auth_events(ts,event,username,user_id,ip,detail) "
                      "VALUES(?,?,?,?,?,?)", (_now(), event, username, user_id, ip, detail))
    except Exception:
        pass


def recent_events(limit: int = 100) -> list[dict]:
    with store.LOCK, store.connect() as c:
        rows = c.execute("SELECT ts,event,username,ip,detail FROM auth_events "
                         "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


# -------------------------------------------------------------------- users
def user_count() -> int:
    with store.LOCK, store.connect() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def _row_to_user(row) -> dict | None:
    if not row:
        return None
    d = dict(row)
    d.pop("pw_hash", None)
    d["disabled"] = bool(d.get("disabled"))
    return d


def get_user(username: str) -> dict | None:
    with store.LOCK, store.connect() as c:
        return _row_to_user(c.execute("SELECT * FROM users WHERE username=?",
                                       (username,)).fetchone())


def get_user_by_id(uid: int) -> dict | None:
    with store.LOCK, store.connect() as c:
        return _row_to_user(c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())


def list_users() -> list[dict]:
    with store.LOCK, store.connect() as c:
        rows = c.execute("SELECT id,username,role,disabled,created,pw_changed "
                         "FROM users ORDER BY id").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["disabled"] = bool(d["disabled"])
            out.append(d)
        return out


def create_user(username: str, password: str, role: str = "user") -> dict:
    username = (username or "").strip()
    if not username:
        raise ValueError("Username required.")
    if role not in ("admin", "user"):
        role = "user"
    with store.LOCK, store.connect() as c:
        exists = c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if exists:
            raise ValueError("That username is taken.")
        cur = c.execute(
            "INSERT INTO users(username,pw_hash,role,created,pw_changed) VALUES(?,?,?,?,?)",
            (username, pwhash.hash_password(password), role, _now(), _now()))
        c.commit()
        return get_user_by_id(cur.lastrowid)


def delete_user(uid: int) -> bool:
    with store.LOCK, store.connect() as c:
        cur = c.execute("DELETE FROM users WHERE id=?", (uid,))
        return cur.rowcount > 0


def set_disabled(uid: int, disabled: bool) -> bool:
    with store.LOCK, store.connect() as c:
        cur = c.execute("UPDATE users SET disabled=? WHERE id=?", (1 if disabled else 0, uid))
        if disabled:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        return cur.rowcount > 0


def set_password(uid: int, new_password: str):
    with store.LOCK, store.connect() as c:
        c.execute("UPDATE users SET pw_hash=?, pw_changed=? WHERE id=?",
                  (pwhash.hash_password(new_password), _now(), uid))


def verify_login(username: str, password: str) -> dict | None:
    """Return the user dict on success, else None. Handles hash upgrades."""
    with store.LOCK, store.connect() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["disabled"]:
        # run a dummy verify to keep timing roughly constant
        pwhash.verify_password("scrypt$16384$8$1$00$00", password)
        return None
    if not pwhash.verify_password(row["pw_hash"], password):
        return None
    if pwhash.needs_rehash(row["pw_hash"]):
        set_password(row["id"], password)
    return _row_to_user(row)


# ----------------------------------------------------------------- lockout
def is_locked(username: str) -> tuple[bool, int]:
    now = datetime.now().timestamp()
    with _fail_lock:
        hits = [t for t in _failures.get(username, []) if now - t < _WINDOW]
        _failures[username] = hits
        if len(hits) >= _MAX_FAIL:
            retry = min(_WINDOW, 30 * (len(hits) - _MAX_FAIL + 1))
            return True, int(retry)
    return False, 0


def register_failure(username: str):
    now = datetime.now().timestamp()
    with _fail_lock:
        _failures.setdefault(username, []).append(now)


def clear_failures(username: str):
    with _fail_lock:
        _failures.pop(username, None)


# ---------------------------------------------------------------- sessions
def create_session(user_id: int, ip: str = "", user_agent: str = "") -> tuple[str, str]:
    """Create a session; return (raw_token_for_cookie, csrf_token)."""
    raw = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = datetime.now()
    expires = (now + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    with store.LOCK, store.connect() as c:
        c.execute("INSERT INTO sessions(token_hash,user_id,csrf,created,last_seen,expires,ip,user_agent) "
                  "VALUES(?,?,?,?,?,?,?,?)",
                  (_hash_token(raw), user_id, csrf, _now(), _now(), expires,
                   ip, (user_agent or "")[:300]))
    return raw, csrf


def get_session(raw_token: str) -> dict | None:
    """Validate a cookie token. Returns {user, csrf, token_hash} or None.

    Expired sessions are deleted. Valid sessions get a rolling idle expiry.
    """
    if not raw_token:
        return None
    th = _hash_token(raw_token)
    now = datetime.now()
    with store.LOCK, store.connect() as c:
        row = c.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
        if not row:
            return None
        try:
            exp = datetime.strptime(row["expires"], "%Y-%m-%d %H:%M:%S")
        except Exception:
            exp = now - timedelta(seconds=1)
        if now >= exp:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            return None
        urow = c.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
        if not urow or urow["disabled"]:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            return None
        new_exp = (now + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        c.execute("UPDATE sessions SET last_seen=?, expires=? WHERE token_hash=?",
                  (_now(), new_exp, th))
    return {"user": _row_to_user(urow), "csrf": row["csrf"], "token_hash": th}


def revoke_session(raw_token: str):
    if not raw_token:
        return
    with store.LOCK, store.connect() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (_hash_token(raw_token),))


def revoke_others(user_id: int, keep_raw_token: str) -> int:
    keep = _hash_token(keep_raw_token) if keep_raw_token else ""
    with store.LOCK, store.connect() as c:
        cur = c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?",
                        (user_id, keep))
        return cur.rowcount


def list_sessions(user_id: int, current_raw: str = "") -> list[dict]:
    cur_hash = _hash_token(current_raw) if current_raw else ""
    with store.LOCK, store.connect() as c:
        rows = c.execute("SELECT token_hash,created,last_seen,expires,ip,user_agent "
                         "FROM sessions WHERE user_id=? ORDER BY last_seen DESC",
                         (user_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["current"] = (d.pop("token_hash") == cur_hash)
            out.append(d)
        return out
