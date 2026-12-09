# ReconMaster toolbox — all external CLI tools live here so the host only needs
# Docker. The Python app shells into this container (`docker exec`) to run them.
#
# Build (one-time, slow): docker compose -f docker/docker-compose.yml build
FROM golang:1.23-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates python3 python3-pip python3-venv nmap curl \
    && rm -rf /var/lib/apt/lists/*

# --- TLS-intercepting proxy / antivirus support (e.g. Kaspersky) ------------
# A proxy or AV that inspects HTTPS re-signs every connection with its OWN root
# CA. This container doesn't know that CA, so Go/pip/git fetches fail with
# "x509: certificate signed by unknown authority". Two ways to fix it:
#   1) PREFERRED (build stays verified): export your proxy/AV root CA in PEM
#      form into docker/certs/<anything>.crt — every *.crt there is trusted.
#   2) ESCAPE HATCH: build with `--build-arg INSECURE_TLS=1` to skip TLS
#      verification for the build-time fetches (use only on a machine you trust).
COPY certs/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates || true

# Point pip / requests / OpenSSL at the system CA bundle (not just certifi), so a
# CA dropped in docker/certs/ is trusted by every tool here, not only by Go.
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

ARG INSECURE_TLS=0

ENV GOBIN=/usr/local/bin
ENV GOFLAGS=-buildvcs=false

# ProjectDiscovery + classic recon tooling. With INSECURE_TLS=1 we fetch straight
# from the VCS with cert/sum verification off (for TLS-intercepted networks).
RUN if [ "$INSECURE_TLS" = "1" ]; then \
        echo ">> INSECURE_TLS=1: skipping TLS verification for Go module fetches"; \
        export GOINSECURE='*' GOSUMDB=off GOPROXY=direct GIT_SSL_NO_VERIFY=1; \
        git config --global http.sslVerify false; \
    fi; \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
 && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install -v github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest \
 && go install -v github.com/tomnomnom/waybackurls@latest \
 && go install -v github.com/lc/gau/v2/cmd/gau@latest \
 && go install -v github.com/hahwul/dalfox/v2@latest

# subcracker (0xsh4n) + Shodan/Censys CLIs
RUN if [ "$INSECURE_TLS" = "1" ]; then \
        export GIT_SSL_NO_VERIFY=1; \
        PIP_TLS="--trusted-host pypi.org --trusted-host files.pythonhosted.org"; \
    fi; \
    pip3 install --no-cache-dir --break-system-packages $PIP_TLS shodan censys \
 && git clone --depth 1 https://github.com/0xsh4n/subcracker.git /opt/subcracker \
 && (pip3 install --no-cache-dir --break-system-packages $PIP_TLS -r /opt/subcracker/requirements.txt || true)

# Pre-pull nuclei templates (best effort; also refreshed at runtime)
RUN nuclei -update-templates || true

WORKDIR /work
# Keep the container alive so the app can `docker exec` into it on demand.
CMD ["sleep", "infinity"]
