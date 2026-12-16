#!/bin/sh
# Emit a useful startup snapshot for `docker logs reconmaster-tools`.
set -u

printf '{"event":"toolbox_starting","time":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if install-tools.sh check; then
    printf '{"event":"toolbox_ready","time":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
else
    rc=$?
    printf '{"event":"toolbox_degraded","exit_code":%s,"time":"%s"}\n' "$rc" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

exec "$@"
