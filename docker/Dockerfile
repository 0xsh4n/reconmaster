# ReconMaster toolbox — all external CLI tools live here so the host only needs
# Docker. The Python app shells into this container (`docker exec`) to run them.
#
# Tools are installed as PREBUILT linux/amd64 RELEASE BINARIES pulled straight
# from each project's GitHub releases (see install-tools.sh) — no Go compiler and
# no module proxy, so the build is fast and has far fewer moving parts.
#
# Build (one-time): docker compose -f docker/docker-compose.yml build
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip tar git \
        python3 python3-pip python3-venv nmap \
    && rm -rf /var/lib/apt/lists/*

# --- TLS-intercepting proxy / antivirus support ----------------------------
# A proxy or AV that inspects HTTPS re-signs every connection with its OWN root
# CA. This container doesn't know that CA, so downloads from GitHub / PyPI fail
# with "x509: certificate signed by unknown authority". Two ways to fix it:
#   1) PREFERRED (downloads stay verified): export your proxy/AV root CA in PEM
#      form into docker/certs/<anything>.crt — every *.crt there is trusted.
#   2) ESCAPE HATCH: build with `--build-arg INSECURE_TLS=1` to skip TLS
#      verification for the build-time downloads (only on a machine you trust).
COPY certs/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates || true

# Point pip / requests / OpenSSL at the system CA bundle (not just certifi), so a
# CA dropped in docker/certs/ is trusted by every tool here.
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

ARG INSECURE_TLS=0

# Download the recon CLIs as prebuilt release binaries. (sed strips any CRLF
# line endings in case the script was checked out on Windows.)
COPY install-tools.sh /usr/local/bin/install-tools.sh
RUN sed -i 's/\r$//' /usr/local/bin/install-tools.sh \
 && chmod +x /usr/local/bin/install-tools.sh \
 && INSECURE_TLS=${INSECURE_TLS} /usr/local/bin/install-tools.sh

# subcracker (0xsh4n) + Shodan/Censys CLIs
RUN if [ "$INSECURE_TLS" = "1" ]; then \
        export GIT_SSL_NO_VERIFY=1; \
        PIP_TLS="--trusted-host pypi.org --trusted-host files.pythonhosted.org"; \
    fi; \
    pip3 install --no-cache-dir --break-system-packages $PIP_TLS shodan censys mitmproxy arjun \
 && git clone --depth 1 https://github.com/0xsh4n/subcracker.git /opt/subcracker \
 && (pip3 install --no-cache-dir --break-system-packages $PIP_TLS -r /opt/subcracker/requirements.txt || true)

# mitmproxy addon that forwards captured flows to the app's ingest endpoint.
COPY mitm_addon.py /opt/bountrex/mitm_addon.py

# Pre-pull nuclei templates (best effort; also refreshed at runtime)
RUN nuclei -update-templates || true

# Build gate: health-check EVERY tool in the registry (release binaries + the
# pip/git/apt tools added above). Fails the build if any is missing.
RUN install-tools.sh check

# Report toolbox readiness and the installed tool versions to `docker logs` at
# each container start. Scan commands themselves are launched with `docker exec`
# and their live output is shown in the Bountrex assessment activity panel.
COPY toolbox-entrypoint.sh /usr/local/bin/toolbox-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/toolbox-entrypoint.sh \
 && chmod +x /usr/local/bin/toolbox-entrypoint.sh

WORKDIR /work
# Keep the container alive so the app can `docker exec` into it on demand.
ENTRYPOINT ["/usr/local/bin/toolbox-entrypoint.sh"]
CMD ["sleep", "infinity"]
