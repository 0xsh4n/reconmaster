#!/bin/sh
# Install the recon CLIs as PREBUILT linux/amd64 binaries straight from each
# project's GitHub releases — no Go compiler, no module proxy. Run inside the
# Docker build; see docker/Dockerfile.
#
# Honours INSECURE_TLS=1 (skip cert verification, for TLS-intercepted networks).
# Prefer dropping your proxy/AV root CA into docker/certs/*.crt instead.
set -eu

CURLK=""
if [ "${INSECURE_TLS:-0}" = "1" ]; then
    echo ">> INSECURE_TLS=1: curl will NOT verify TLS certificates"
    CURLK="-k"
fi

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

# Resolve the latest release of a repo and install its matching asset.
#   install_release <owner/repo> <binary-name> <asset-match-regex>
install_release() {
    repo="$1"; bin="$2"; pat="$3"
    tmp=$(mktemp -d)
    echo ">> ${bin}: resolving latest release of ${repo}"
    if ! curl -fsS $CURLK "https://api.github.com/repos/${repo}/releases/latest" \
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
        echo "!! ${bin}: no asset matched /${pat}/ in the latest release of ${repo}" >&2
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

# ProjectDiscovery (asset: <bin>_<ver>_linux_amd64.zip)
install_release projectdiscovery/subfinder   subfinder          'linux_amd64\.zip$'
install_release projectdiscovery/dnsx         dnsx               'linux_amd64\.zip$'
install_release projectdiscovery/httpx        httpx              'linux_amd64\.zip$'
install_release projectdiscovery/katana       katana             'linux_amd64\.zip$'
install_release projectdiscovery/nuclei       nuclei             'linux_amd64\.zip$'
install_release projectdiscovery/interactsh   interactsh-client  'interactsh-client_.*linux_amd64\.zip$'

# Classic recon tools
install_release lc/gau                        gau                'linux_amd64\.tar\.gz$'
install_release hahwul/dalfox                  dalfox             'linux-x86_64\.tar\.gz$'
install_release tomnomnom/waybackurls          waybackurls        'linux[-_]amd64.*\.(tgz|tar\.gz)$'

echo ">> all recon tools installed to /usr/local/bin"
