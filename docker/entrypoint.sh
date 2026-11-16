#!/bin/sh
# Prepares the Luna Linux client from the read-only mount (/opt/luna-src) into /opt/luna (container-only, gone when
# the container is removed), then starts the server. The client bundle holds the DPoD client secret: never printed.
set -eu
if [ -d /opt/luna-src ] && [ -n "$(ls -A /opt/luna-src 2>/dev/null)" ]; then
  # The DPoD download is a zip with a tar inside; accept the unpacked folder, the tar, or both.
  cp -R /opt/luna-src/. /opt/luna/
  tarball=$(ls /opt/luna/*.tar 2>/dev/null | head -n 1 || true)
  if [ -n "$tarball" ] && [ ! -x /opt/luna/bin/64/cmu ]; then tar -xf "$tarball" -C /opt/luna; fi
  # No setenv: DPoD's Chrystoki.conf uses paths relative to the client folder; ChrystokiConfigurationPath=/opt/luna
  # (Dockerfile) points the library at it and luna.ps1 runs cmu from /opt/luna.
  mkdir -p /opt/luna/lock
  echo "c360: Luna client ready ($( [ -f /opt/luna/Chrystoki.conf ] && echo config found || echo config MISSING ))"
else
  echo "c360: no Luna client mounted at /opt/luna-src; luna collector will be skipped with an error"
fi
# Site settings: config/c360.container.json mounted from the host if present, else the generic sample.
if [ -z "${C360_CONFIG:-}" ]; then
  if [ -f /app/config/c360.container.json ]; then export C360_CONFIG=/app/config/c360.container.json
  else export C360_CONFIG=/app/config.sample/c360.container.sample.json; echo "c360: no config/c360.container.json; using the sample"; fi
fi
# Demo mode (compose.demo.yaml): fill an empty inbox with the fictional contoso.example data; no secrets, no HSM.
if [ "${C360_DEMO:-}" = "1" ] && [ -z "$(ls -A "${C360_INBOX:-/data/inbox}" 2>/dev/null)" ]; then
  node /app/tools/make-demo-inbox.mjs "${C360_INBOX:-/data/inbox}" >/dev/null && echo "c360: demo mode, fictional data in ${C360_INBOX:-/data/inbox}"
fi
exec "$@"
