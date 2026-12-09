"""Password hashing — Argon2id when available, stdlib scrypt as a fallback.

PROMPT 03 asks for Argon2id. argon2-cffi is listed in requirements, but the app
must still run if it is not installed, so this transparently falls back to
``hashlib.scrypt`` (memory-hard, standard library). Stored hashes are
self-describing (``$argon2id$...`` or ``scrypt$...``) so verification works
regardless of which produced them, and a scrypt hash is upgraded to Argon2id on
the next successful login once argon2-cffi is present.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

try:
    from argon2 import PasswordHasher
    from argon2 import exceptions as _argon_exc

    _PH = PasswordHasher()  # Argon2id with sensible defaults
    _HAS_ARGON2 = True
except Exception:  # pragma: no cover - exercised only where argon2 is absent
    _PH = None
    _HAS_ARGON2 = False

ALGO = "argon2id" if _HAS_ARGON2 else "scrypt"

# scrypt cost — 2**14 keeps memory ~16 MiB (under hashlib's 32 MiB default cap)
# while staying memory-hard; login stays well under ~100 ms.
_N, _R, _P, _DKLEN = 2 ** 14, 8, 1, 32


def hash_password(pw: str) -> str:
    pw = pw or ""
    if _HAS_ARGON2:
        return _PH.hash(pw)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${dk.hex()}"


def verify_password(stored: str, pw: str) -> bool:
    stored, pw = stored or "", pw or ""
    try:
        if stored.startswith("$argon2"):
            if not _HAS_ARGON2:
                return False
            try:
                _PH.verify(stored, pw)
                return True
            except _argon_exc.VerifyMismatchError:
                return False
            except Exception:
                return False
        if stored.startswith("scrypt$"):
            _, n, r, p, salt_hex, dk_hex = stored.split("$")
            dk = hashlib.scrypt(pw.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                n=int(n), r=int(r), p=int(p), dklen=len(dk_hex) // 2)
            return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False
    return False


def needs_rehash(stored: str) -> bool:
    """True if the stored hash should be re-created (weaker params / old algo)."""
    if not _HAS_ARGON2:
        return False
    if stored.startswith("scrypt$"):
        return True  # argon2 now available — upgrade on next login
    if stored.startswith("$argon2"):
        try:
            return _PH.check_needs_rehash(stored)
        except Exception:
            return False
    return False


def strength_issues(pw: str) -> list[str]:
    """Return a list of unmet password requirements (empty = acceptable)."""
    pw = pw or ""
    issues = []
    if len(pw) < 10:
        issues.append("at least 10 characters")
    if not re.search(r"[a-z]", pw):
        issues.append("a lowercase letter")
    if not re.search(r"[A-Z]", pw):
        issues.append("an uppercase letter")
    if not re.search(r"\d", pw):
        issues.append("a digit")
    return issues
