"""Reset (or create) a local Bountrex admin account from the command line.

Use this when you're locked out of the web UI — a forgotten admin password, or
too many failed attempts. It talks to the same SQLite DB the app uses
(``reconmaster.db``, or ``RECONMASTER_DB``), so stop the app first or run it
alongside; either way, RESTART the app afterwards to clear the in-memory
login lockout.

    # set a password you choose (recommended — the password stays off the wire):
    python reset_admin.py admin "MyNewPassw0rd"

    # let it generate a strong password and print it once:
    python reset_admin.py admin --generate

    # defaults the username to "admin":
    python reset_admin.py --generate

The password must be at least 10 characters with a lowercase letter, an
uppercase letter and a digit. An existing user's password is updated; a missing
user is created as an admin. All the user's existing sessions are revoked.
"""

from __future__ import annotations

import secrets
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from recon import accounts, pwhash, store  # noqa: E402


def _generate(length: int = 20) -> str:
    """A strong password that satisfies strength_issues (lower/upper/digit)."""
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if not pwhash.strength_issues(pw):
            return pw


def main(argv: list[str]) -> int:
    args = [a for a in argv if a != "--generate"]
    generate = "--generate" in argv
    username = (args[0] if len(args) >= 1 else "admin").strip() or "admin"
    password = args[1] if len(args) >= 2 else None

    if generate and password:
        print("Give a password OR --generate, not both.")
        return 2
    if not generate and not password:
        print("Provide a new password, or pass --generate.\n"
              '  python reset_admin.py admin "MyNewPassw0rd"\n'
              "  python reset_admin.py admin --generate")
        return 2

    if generate:
        password = _generate()

    issues = pwhash.strength_issues(password)
    if issues:
        print("Password needs " + ", ".join(issues) + ".")
        return 2

    store.init_db()
    accounts.init_db()

    user = accounts.get_user(username)
    if user:
        accounts.set_password(user["id"], password)
        # Make sure this account can actually be used, and drop stale sessions.
        if user.get("disabled"):
            accounts.set_disabled(user["id"], False)
        accounts.revoke_others(user["id"], "")
        accounts.clear_failures(username)
        accounts.log_event("password_reset_cli", username=username, user_id=user["id"])
        action = f"Password reset for existing {user['role']} '{username}'."
    else:
        user = accounts.create_user(username, password, role="admin")
        accounts.log_event("admin_created_cli", username=username, user_id=user["id"])
        action = f"Created new admin '{username}'."

    print(action)
    if generate:
        print(f"New password: {password}")
        print("Copy it now; it is not stored anywhere in plain text.")
    print("Now RESTART the app to clear the login lockout, then sign in. "
          "Change the password from the UI afterwards if you like.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
