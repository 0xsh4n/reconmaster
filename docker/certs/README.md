# Extra root CAs for the toolbox build

If your machine runs a TLS-intercepting proxy or antivirus (common on corporate
and some consumer AV setups), HTTPS inside the Docker build fails with:

```
x509: certificate signed by unknown authority
```

To fix it **and keep the build fully verified**, drop the interception **root
CA** here as a PEM file with a `.crt` extension (any filename), then rebuild.
Every `*.crt` in this folder is installed into the image's trust store at build
time.

## Export the interception root CA on Windows

1. Press `Win+R`, run `certmgr.msc`.
2. Open **Trusted Root Certification Authorities → Certificates**.
3. Find the root your proxy/AV installed (its name usually matches your AV or
   proxy vendor). If unsure which one, your IT/security team can tell you.
4. Right-click → **All Tasks → Export…** → **No, do not export the private key**
   → **Base-64 encoded X.509 (.CER)** → save it.
5. Copy that file here and rename it to end in `.crt` (e.g. `proxy-ca.crt`).
6. Rebuild: `docker compose -f docker/docker-compose.yml build`

On **macOS/Linux** export the root from Keychain Access / your trust store in
PEM form and drop it here the same way.

A root CA certificate is public (it contains no private key), but it is
machine-specific, so **every `*.crt` here is git-ignored** and never committed.

## Prefer not to export a cert?

Build with the escape hatch instead (skips TLS verification for the build's
downloads — use only on a machine you trust):

```
docker compose -f docker/docker-compose.yml build --build-arg INSECURE_TLS=1
```
