"""Encryption at rest for stored credentials (PROMPT 02-B).

API keys are encrypted with Fernet (AES-128-CBC + HMAC). The encryption key lives
*outside* the database, in ``instance/secret.key`` (created on first use, 0600),
or in the ``RECONMASTER_SECRET_KEY`` environment variable which takes precedence.

Losing the key makes stored credentials unrecoverable — back it up alongside, but
separate from, the database. The key file must never be committed (see .gitignore).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from . import store

_KEY_PATH = store.DB_PATH.parent / "instance" / "secret.key"
_FERNET = None


def _load_key() -> bytes:
    env = os.environ.get("RECONMASTER_SECRET_KEY")
    if env:
        return env.strip().encode("ascii")
    if _KEY_PATH.exists():
        return _KEY_PATH.read_bytes().strip()
    _KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    _KEY_PATH.write_bytes(key)
    try:
        os.chmod(_KEY_PATH, 0o600)  # best-effort; no-op on some platforms
    except Exception:
        pass
    return key


def _fernet() -> Fernet:
    global _FERNET
    if _FERNET is None:
        _FERNET = Fernet(_load_key())
    return _FERNET


def encrypt(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, Exception):
        return ""


def app_secret() -> bytes:
    """A stable secret for Flask signing, derived from the encryption key."""
    return hashlib.sha256(_load_key() + b"reconmaster-flask").digest()


def mask(value: str) -> str:
    """Masked hint for display — never the full secret."""
    if not value:
        return ""
    if len(value) <= 8:
        return "•" * len(value)
    return "•" * 6 + value[-4:]
