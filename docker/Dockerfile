# ReconMaster toolbox — all external CLI tools live here so the host only needs
# Docker. The Python app shells into this container (`docker exec`) to run them.
#
# Build (one-time, slow): docker compose -f docker/docker-compose.yml build
FROM golang:1.23-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates python3 python3-pip python3-venv nmap curl \
    && rm -rf /var/lib/apt/lists/*

ENV GOBIN=/usr/local/bin
ENV GOFLAGS=-buildvcs=false

# ProjectDiscovery + classic recon tooling
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
 && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install -v github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest \
 && go install -v github.com/tomnomnom/waybackurls@latest \
 && go install -v github.com/lc/gau/v2/cmd/gau@latest \
 && go install -v github.com/hahwul/dalfox/v2@latest

# subcracker (0xsh4n) + Shodan/Censys CLIs
RUN pip3 install --no-cache-dir --break-system-packages shodan censys \
 && git clone --depth 1 https://github.com/0xsh4n/subcracker.git /opt/subcracker \
 && (pip3 install --no-cache-dir --break-system-packages -r /opt/subcracker/requirements.txt || true)

# Pre-pull nuclei templates (best effort; also refreshed at runtime)
RUN nuclei -update-templates || true

WORKDIR /work
# Keep the container alive so the app can `docker exec` into it on demand.
CMD ["sleep", "infinity"]
