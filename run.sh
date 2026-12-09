#!/usr/bin/env bash
# ReconMaster launcher for Linux / macOS (Kali-friendly) — mirrors run.bat.
# Always runs from this script's own directory, so the `recon` package is on the
# import path and you never hit "ModuleNotFoundError: No module named 'recon'",
# no matter where you call it from.
set -e
cd "$(dirname "$0")"

# Prefer python3 (Kali/Debian default); fall back to python.
PY=python3
command -v python3 >/dev/null 2>&1 || PY=python

# If a local virtualenv exists, use it (recommended on Debian/Kali — PEP 668
# marks the system Python as externally managed, so a venv avoids pip errors).
if [ -d ".venv" ]; then
  # shellcheck disable=SC1091
  . .venv/bin/activate
fi

exec "$PY" app.py "$@"
