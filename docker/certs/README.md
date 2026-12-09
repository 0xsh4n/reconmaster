# Extra root CAs for the toolbox build

If your machine runs a TLS-intercepting proxy or antivirus (e.g. **Kaspersky**,
Zscaler, a corporate proxy), HTTPS inside the Docker build fails with:

```
x509: certificate signed by unknown authority
```

To fix it **and keep the build fully verified**, drop your proxy/AV **root CA**
here as a PEM file with a `.crt` extension (any filename), then rebuild. Every
`*.crt` in this folder is installed into the image's trust store at build time.

## Export the Kaspersky root CA on Windows

1. Press `Win+R`, run `certmgr.msc`.
2. Open **Trusted Root Certification Authorities → Certificates**.
3. Find the entry issued by **Kaspersky** (e.g. "Kaspersky Anti-Virus Personal
   Root Certificate").
4. Right-click → **All Tasks → Export…** → **No, do not export the private key**
   → **Base-64 encoded X.509 (.CER)** → save it.
5. Copy that file here and rename it to `kaspersky.crt`.
6. Rebuild: `docker compose -f docker/docker-compose.yml build`

A root CA certificate is public (it contains no private key), so this file is
safe to keep — but it's machine-specific, so `*.crt` here is git-ignored.

## Prefer not to export a cert?

Build with the escape hatch instead (skips TLS verification for the build's
downloads — use only on a machine you trust):

```
docker compose -f docker/docker-compose.yml build --build-arg INSECURE_TLS=1
```
