#!/usr/bin/env python3
"""Pre-commit secret / leak guard for ReconMaster.

Scans what you're about to commit for **secret & token leaks** and **sensitive
files**, and blocks the commit (non-zero exit) if it finds any. It is pure
stdlib + git, so it runs the same on Kali/Linux, macOS and Windows with no extra
dependencies.

What it catches
  * provider / cloud keys: AWS, Google, GitHub, GitLab, Slack, Stripe, SendGrid,
    OpenAI / DeepSeek (`sk-...`), JWTs, private-key blocks,
  * generic ``api_key = "..."`` / ``token: "..."`` style assignments with a real
    looking value,
  * staging of sensitive files: ``.env``, ``*.db`` (the scan store can hold
    *discovered* secrets!), ``methodology.json``, keys/certs, ``docker/.env``, etc.

Usage
  python scripts/secret_scan.py            # scan staged changes (pre-commit default)
  python scripts/secret_scan.py --all      # scan all tracked files (audit)
  python scripts/secret_scan.py --paths a b # scan specific paths

Suppress a known false positive by putting one of these on the line:
  ``# pragma: allowlist secret``   ``gitleaks:allow``   ``# nosec``

This mirrors the secret patterns in ``recon/jsanalyzer.py`` but is intentionally
self-contained so the hook never needs the app's virtualenv.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys

# Git pipes the hook's stdout, which on Windows defaults to cp1252 - that can't
# encode non-ASCII output or arbitrary repo content and would crash the commit
# (UnicodeEncodeError). Force UTF-8 with replacement so we never die on output.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # py3.7+
    except Exception:  # pragma: no cover
        pass


def _red(s: str) -> str:
    """ANSI-red only when writing to a real terminal (not when git pipes us)."""
    try:
        return f"\033[1;31m{s}\033[0m" if sys.stderr.isatty() else s
    except Exception:
        return s

# --------------------------------------------------------------------------- #
# Secret patterns: (label, regex, is_high_confidence)
# --------------------------------------------------------------------------- #
PATTERNS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), True),
    ("AWS secret access key",
     re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}\b"), True),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), True),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"), True),
    ("GitLab PAT", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}\b"), True),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"), True),
    ("Slack webhook",
     re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"), True),
    ("Stripe secret key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{24,}\b"), True),
    ("OpenAI / DeepSeek key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), True),
    ("SendGrid API key",
     re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"), True),
    ("JWT",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), True),
    ("Private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), True),
    # Lower-confidence: NAME = "value" where NAME looks secret-ish.
    ("Generic secret assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|"
                r"auth[_-]?token|client[_-]?secret|private[_-]?key|passwd|password)\b"
                r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]"), False),
]

# Values that are obviously placeholders - ignore them for the generic rule.
_PLACEHOLDER = re.compile(
    r"^(?:your|example|changeme|change_me|placeholder|dummy|test|sample|redacted|"
    r"xxx+|none|null|todo|\*+|<|\$\{|\{\{|sk-\.\.\.|\.\.\.)", re.I)

# Inline suppression tokens.
_ALLOW_INLINE = ("pragma: allowlist secret", "gitleaks:allow", "# nosec", "noqa: secret")

# Sensitive file globs - these should never be committed.
SENSITIVE_GLOBS = [
    ".env", ".env.*", "*/.env", "*/.env.*",
    "*.db", "*.db-wal", "*.db-shm", "*.sqlite", "*.sqlite3",
    "methodology.json", "*/methodology.json",
    "*.pem", "*.key", "*.pfx", "*.p12", "*.keystore", "*.jks",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "credentials", "credentials.json", ".netrc", ".npmrc", ".pypirc",
]
# ...but these are safe templates.
SENSITIVE_ALLOW = {".env.example", ".env.sample", ".env.template", ".env.dist"}

# Don't bother scanning the content of these (huge / binary / vendored).
SKIP_CONTENT_GLOBS = ["*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.pdf",
                      "*.zip", "*.gz", "*.tar", "*.woff", "*.woff2", "*.ttf",
                      "*.mp4", "*.mp3", "*.lock", "*.min.js", "*.map"]
MAX_SCAN_BYTES = 1_000_000


def _git(args: list[str]) -> str:
    try:
        return subprocess.run(["git"] + args, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", check=False).stdout
    except FileNotFoundError:
        print("secret-scan: git not found on PATH.", file=sys.stderr)
        sys.exit(2)


def _repo_root() -> str:
    return _git(["rev-parse", "--show-toplevel"]).strip() or "."


def staged_files() -> list[str]:
    out = _git(["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
    return [p for p in out.split("\0") if p]


def tracked_files() -> list[str]:
    out = _git(["ls-files", "-z"])
    return [p for p in out.split("\0") if p]


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _matches(path: str, globs: list[str]) -> bool:
    low = path.replace("\\", "/")
    base = _basename(low)
    return any(fnmatch.fnmatch(low, g) or fnmatch.fnmatch(base, g) for g in globs)


def is_sensitive_path(path: str) -> bool:
    if _basename(path) in SENSITIVE_ALLOW:
        return False
    return _matches(path, SENSITIVE_GLOBS)


def _content(path: str, staged: bool) -> str | None:
    if staged:
        raw = subprocess.run(["git", "show", f":{path}"], capture_output=True, check=False).stdout
    else:
        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_SCAN_BYTES + 1)
        except OSError:
            return None
    if not raw or b"\0" in raw[:4096]:  # binary
        return None
    if len(raw) > MAX_SCAN_BYTES:
        raw = raw[:MAX_SCAN_BYTES]
    return raw.decode("utf-8", errors="ignore")


def _redact(s: str) -> str:
    s = s.strip()
    return f"{s[:4]}...{s[-4:]} ({len(s)} chars)" if len(s) > 12 else "..."


def scan_content(path: str, text: str) -> list[tuple[int, str, str]]:
    findings = []
    for i, line in enumerate(text.splitlines(), 1):
        if any(tok in line for tok in _ALLOW_INLINE):
            continue
        for label, rx, high in PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            if not high:
                val = (m.group(1) if m.groups() else m.group(0))
                if _PLACEHOLDER.match(val) or "{" in val or "}" in val or "$" in val:
                    continue
            findings.append((i, label, _redact(m.group(0))))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Secret / leak pre-commit guard.")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true", help="scan staged changes (default)")
    g.add_argument("--all", action="store_true", help="scan all tracked files")
    ap.add_argument("--paths", nargs="*", help="scan these specific paths")
    args = ap.parse_args()

    if args.paths:
        files, staged = args.paths, False
    elif args.all:
        files, staged = tracked_files(), False
    else:
        files, staged = staged_files(), True

    sensitive_hits: list[str] = []
    secret_hits: list[str] = []

    for path in files:
        if is_sensitive_path(path):
            sensitive_hits.append(path)
            continue  # don't also dump its contents
        if _matches(path, SKIP_CONTENT_GLOBS):
            continue
        text = _content(path, staged)
        if text is None:
            continue
        for line_no, label, preview in scan_content(path, text):
            secret_hits.append(f"{path}:{line_no}: {label}  [{preview}]")

    if not sensitive_hits and not secret_hits:
        print("secret-scan: clean - no secrets or sensitive files detected. [OK]")
        return 0

    print("\n" + _red("[X] secret-scan BLOCKED the commit") + "\n", file=sys.stderr)
    if sensitive_hits:
        print("  Sensitive files staged (should never be committed):", file=sys.stderr)
        for p in sensitive_hits:
            print(f"    - {p}", file=sys.stderr)
        print("    -> unstage them:  git restore --staged <file>   "
              "(and add to .gitignore)\n", file=sys.stderr)
    if secret_hits:
        print("  Possible secret/token leaks:", file=sys.stderr)
        for h in secret_hits:
            print(f"    - {h}", file=sys.stderr)
        print("    -> remove the secret, use an env var / .env, then re-stage.\n"
              "      False positive? add  # pragma: allowlist secret  on that line.\n",
              file=sys.stderr)
    print("  To bypass intentionally (discouraged):  git commit --no-verify\n",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
