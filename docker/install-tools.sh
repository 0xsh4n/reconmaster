#!/bin/sh
# Install (and health-check) the recon CLIs as PREBUILT linux/amd64 binaries
# straight from each project's GitHub releases — no Go compiler, no module proxy.
# Run inside the Docker build; see docker/Dockerfile.
#
# Usage:
#   install-tools.sh [install]   install the release binaries, then verify them
#   install-tools.sh check       health-check EVERY toolchain tool (see the
#                                 registry in recon/toolregistry.py) and exit
#                                 non-zero if any is missing — used as the final
#                                 Docker build gate, and runnable by hand:
#                                   docker exec reconmaster-tools install-tools.sh check
#
# Env knobs:
#   INSECURE_TLS=1        skip curl cert verification (TLS-intercepted networks)
#   FORCE=1               reinstall even if a binary is already present
#   PIN_<TOOL>=v1.2.3     pin a release tag, e.g. PIN_NUCLEI=v3.3.0 (reproducible
#                         builds); default is each project's latest release
set -eu

CURLK=""
if [ "${INSECURE_TLS:-0}" = "1" ]; then
    echo ">> INSECURE_TLS=1: curl will NOT verify TLS certificates"
    CURLK="-k"
fi

have() { command -v "$1" >/dev/null 2>&1; }

# Printed when a download fails with what looks like a TLS/cert problem.
tls_help() {
    cat >&2 <<'EOF'

   >> This is a TLS / certificate problem. Your network almost certainly runs a
      TLS-intercepting proxy or antivirus whose root CA this build doesn't trust.
      Fix it one of two ways, then rebuild:
        1) PREFERRED (stays verified): export that root CA (PEM) to
           docker/certs/<name>.crt  (see docker/certs/README.md), then
             docker compose -f docker/docker-compose.yml build
        2) QUICK (skips verification):
             docker compose -f docker/docker-compose.yml build --build-arg INSECURE_TLS=1
EOF
}

# If the captured curl stderr mentions a cert issue, print the TLS guidance.
maybe_tls_help() {
    if grep -qiE 'certificate|ssl|self.signed|local issuer|tls' "$1" 2>/dev/null; then
        tls_help
    fi
}

# Resolve a release of a repo and install its matching asset.
#   install_release <owner/repo> <binary-name> <asset-match-regex>
# Skips if already installed (unless FORCE=1). Honours PIN_<TOOL> for a fixed tag.
install_release() {
    repo="$1"; bin="$2"; pat="$3"
    if have "$bin" && [ "${FORCE:-0}" != "1" ]; then
        echo ">> ${bin}: already present ($(command -v "$bin")) — skip (FORCE=1 to reinstall)"
        return 0
    fi
    # Optional version pin: PIN_SUBFINDER=v2.6.3 -> releases/tags/v2.6.3
    pin_var="PIN_$(printf '%s' "$bin" | tr 'a-z-' 'A-Z_')"
    eval "pin=\${${pin_var}:-}"
    if [ -n "${pin:-}" ]; then
        rel="tags/${pin}"; echo ">> ${bin}: pinned to ${pin}"
    else
        rel="latest"
    fi
    tmp=$(mktemp -d)
    echo ">> ${bin}: resolving ${rel} release of ${repo}"
    if ! curl -fsS $CURLK "https://api.github.com/repos/${repo}/releases/${rel}" \
            -o "${tmp}/rel.json" 2>"${tmp}/err"; then
        echo "!! ${bin}: GitHub API request failed:" >&2
        sed 's/^/      /' "${tmp}/err" >&2
        maybe_tls_help "${tmp}/err"
        exit 1
    fi
    url=$(grep -oE '"browser_download_url"[^,]*' "${tmp}/rel.json" \
            | grep -oE 'https://[^"]+' \
            | grep -Ei "$pat" \
            | head -n1 || true)
    if [ -z "$url" ]; then
        echo "!! ${bin}: no asset matched /${pat}/ in the ${rel} release of ${repo}" >&2
        exit 1
    fi
    echo ">> ${bin}: downloading ${url}"
    if ! curl -fsSL $CURLK "$url" -o "${tmp}/archive" 2>"${tmp}/err"; then
        echo "!! ${bin}: download failed:" >&2
        sed 's/^/      /' "${tmp}/err" >&2
        maybe_tls_help "${tmp}/err"
        exit 1
    fi
    case "$url" in
        *.zip)           unzip -oq "${tmp}/archive" -d "$tmp" ;;
        *.tar.gz|*.tgz)  tar -xzf "${tmp}/archive" -C "$tmp" ;;
        *)               cp "${tmp}/archive" "${tmp}/${bin}" ;;
    esac
    found=$(find "$tmp" -type f -name "$bin" | head -n1 || true)
    if [ -z "$found" ]; then
        echo "!! ${bin}: binary '${bin}' not found inside the archive:" >&2
        find "$tmp" -type f >&2
        exit 1
    fi
    install -m 0755 "$found" "/usr/local/bin/${bin}"
    rm -rf "$tmp"
    echo ">> ${bin}: installed -> $(command -v "$bin")"
}

# ------------------------------------------------------------------ registry --
# Keep this list in step with recon/toolregistry.py (t_tools.py enforces it).
# Each line: <name>|<check command>. Exit 0 from the check == installed.
TOOLSPECS='subfinder|subfinder -version
ffuf|ffuf -V
arjun|arjun -h
subcracker|test -f /opt/subcracker/subcracker.py
dnsx|dnsx -version
httpx|httpx -version
katana|katana -version
gau|gau --version
mitmdump|mitmdump --version
nuclei|nuclei -version
dalfox|dalfox --version
nmap|nmap --version
shodan|shodan version
censys|censys --version
interactsh-client|interactsh-client -version'

# Health-check every registered tool; return non-zero if any is missing.
health_check() {
    specs=$(mktemp)
    printf '%s\n' "$TOOLSPECS" > "$specs"
    ok=0; miss=0; total=0
    printf '%-20s %-9s %s\n' "TOOL" "STATUS" "VERSION"
    printf '%-20s %-9s %s\n' "--------------------" "---------" "----------"
    while IFS='|' read -r name chk; do
        [ -z "$name" ] && continue
        total=$((total + 1))
        if out=$(sh -c "$chk" 2>&1); then
            ver=$(printf '%s' "$out" | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1 || true)
            printf '%-20s %-9s %s\n' "$name" "OK" "${ver:-installed}"
            ok=$((ok + 1))
        else
            printf '%-20s %-9s %s\n' "$name" "MISSING" "-"
            miss=$((miss + 1))
        fi
    done < "$specs"
    rm -f "$specs"
    echo "-------------------------------------------------"
    echo "installed: ${ok}/${total}   missing: ${miss}"
    [ "$miss" -eq 0 ]
}

# ------------------------------------------------------------------ dispatch --
case "${1:-install}" in
    check)
        if health_check; then exit 0; else exit 1; fi ;;
    install|"")
        : ;;  # fall through to the install steps below
    *)
        echo "usage: install-tools.sh [install|check]" >&2; exit 2 ;;
esac

# ProjectDiscovery (asset: <bin>_<ver>_linux_amd64.zip)
install_release projectdiscovery/subfinder   subfinder          'linux_amd64\.zip$'
install_release projectdiscovery/dnsx         dnsx               'linux_amd64\.zip$'
install_release projectdiscovery/httpx        httpx              'linux_amd64\.zip$'
install_release projectdiscovery/katana       katana             'linux_amd64\.zip$'
install_release projectdiscovery/nuclei       nuclei             'linux_amd64\.zip$'
install_release projectdiscovery/interactsh   interactsh-client  'interactsh-client_.*linux_amd64\.zip$'
install_release ffuf/ffuf                    ffuf               'linux_amd64\.tar.gz$'

# Classic recon tools
install_release lc/gau                        gau                'linux_amd64\.tar\.gz$'
install_release hahwul/dalfox                  dalfox             'linux-x86_64\.tar\.gz$'

# Verify the binaries this script is responsible for (pip/git/apt tools are added
# by the Dockerfile and covered by `install-tools.sh check` at the end of it).
echo ">> verifying installed release binaries"
for b in subfinder ffuf dnsx httpx katana nuclei interactsh-client gau dalfox; do
    if have "$b"; then
        echo "   ok: ${b} -> $(command -v "$b")"
    else
        echo "!! ${b}: MISSING after install" >&2
        exit 1
    fi
done
echo ">> all recon release binaries installed to /usr/local/bin"
