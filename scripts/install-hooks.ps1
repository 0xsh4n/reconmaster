# Install the ReconMaster secret-scan pre-commit hook (Windows / PowerShell).
#   powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1
$ErrorActionPreference = "Stop"
$root = (git rev-parse --show-toplevel).Trim()
$src  = Join-Path $root "scripts/hooks/pre-commit"
$dest = Join-Path $root ".git/hooks/pre-commit"

if (-not (Test-Path $src)) {
    Write-Error "$src not found."
    exit 1
}
Copy-Item $src $dest -Force
Write-Host "OK Installed pre-commit secret guard -> $dest"
Write-Host "   It runs scripts/secret_scan.py on every 'git commit'."
Write-Host "   Test it now:  python scripts\secret_scan.py --all"
