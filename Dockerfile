# c360 in one container: dashboard server + collectors (CT logs, Luna HSM, lab inventory, certificate files) on a
# schedule + Let's Encrypt (Posh-ACME) + Entra tenant scan (@sectechtalk/f360-collector, vendored). Debian base because the Thales Luna Linux client needs glibc.
# Secrets and the Luna client are MOUNTED at run time (compose.yaml), never copied into the image.
# Only the Windows certificate stores / TPM stay on each PC (collectors/sources/windows.ps1), by necessity.
FROM node:22-bookworm-slim

# PowerShell 7.6 is the current LTS (7.4 support ended Nov 2026); newer patch releases carry .NET security fixes.
ARG PWSH_VERSION=7.6.10
ARG POSHACME_MIN_VERSION=4.24.0
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends ca-certificates curl libicu72 libssl3 tini \
 && curl -fsSL -o /tmp/pwsh.tgz "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/powershell-${PWSH_VERSION}-linux-x64.tar.gz" \
 && mkdir -p /opt/microsoft/powershell && tar -xzf /tmp/pwsh.tgz -C /opt/microsoft/powershell \
 && chmod +x /opt/microsoft/powershell/pwsh && ln -s /opt/microsoft/powershell/pwsh /usr/local/bin/pwsh && rm /tmp/pwsh.tgz \
 && pwsh -NoProfile -Command "Set-PSRepository PSGallery -InstallationPolicy Trusted; Install-Module Posh-ACME -MinimumVersion ${POSHACME_MIN_VERSION} -Scope AllUsers -Force" \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production PORT=3360 C360_BIND=0.0.0.0 C360_INBOX=/data/inbox C360_TESTS=/data/tests C360_CSR=/data/csr \
    C360_COLLECT_MINUTES=60 C360_COLLECT_SOURCES=pkilab,luna,ct,file,tlsscan,entra,keyvault,awscloud,gcpcloud,detections,digicert,sectigo \
    C360_LUNA_CLIENT=/opt/luna ChrystokiConfigurationPath=/opt/luna C360_LUNA_PIN_FILE=/run/secrets/luna_co_pin \
    F360_CLIENT_SECRET_FILE=/run/secrets/f360_client_secret C360_AWS_KEY_FILE=/run/secrets/aws_collector C360_GCP_KEY_FILE=/run/secrets/gcp_collector \
    C360_DIGICERT_API_KEY_FILE=/run/secrets/digicert_api_key C360_SECTIGO_SECRET_FILE=/run/secrets/sectigo_secret \
    POSHACME_HOME=/data/posh-acme C360_TLS_DIR=/run/c360-tls C360_HTTPS_PORT=3443
WORKDIR /app
# vendor/ holds the shared tenant collector (@sectechtalk/f360-collector, a release .tgz from its own repo): copied
# before npm ci so the build needs no GitHub token and no package registry. Its source is never copied into c360.
COPY package.json package-lock.json ./
COPY vendor ./vendor
# npm, npx and corepack are removed after install: the app never calls them, and the npm CLI carries its own
# vulnerable packages (CodeScanner 360 / Grype).
RUN npm ci --omit=dev && npm cache clean --force \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
COPY server ./server
COPY public ./public
COPY collectors ./collectors
COPY tools ./tools
COPY config/c360.container.sample.json ./config.sample/
COPY docker/entrypoint.sh /usr/local/bin/c360-entrypoint
RUN sed -i "s/\r$//" /usr/local/bin/c360-entrypoint && chmod +x /usr/local/bin/c360-entrypoint && mkdir -p /data/inbox /data/tests /opt/luna && chown -R node:node /data /opt/luna
USER node
EXPOSE 3360 3443
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:3360/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["tini", "--", "c360-entrypoint"]
CMD ["node", "server/index.mjs"]
