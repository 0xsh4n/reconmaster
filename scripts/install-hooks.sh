#!/usr/bin/env bash
# Install the ReconMaster secret-scan pre-commit hook (Linux / macOS / Kali).
#   bash scripts/install-hooks.sh
set -e
ROOT="$(git rev-parse --show-toplevel)"
SRC="$ROOT/scripts/hooks/pre-commit"
DEST="$ROOT/.git/hooks/pre-commit"

if [ ! -f "$SRC" ]; then
  echo "error: $SRC not found." >&2
  exit 1
fi
cp "$SRC" "$DEST"
chmod +x "$DEST"
echo "✓ Installed pre-commit secret guard → $DEST"
echo "  It runs scripts/secret_scan.py on every 'git commit'."
echo "  Test it now:  python scripts/secret_scan.py --all"
