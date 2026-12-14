# c360 - Certificates 360

Certificates 360 is one inventory of **certificates, keys and secrets** across every place they live: AD CS, EJBCA,
OpenBao (Vault), commercial CAs (DigiCert CertCentral, Sectigo Certificate Manager), Azure Key Vault and Microsoft
Entra, AWS (ACM, Secrets Manager, KMS), Google Cloud (Certificate Manager, Secret Manager), Kubernetes, public
Certificate Transparency logs (Let's Encrypt and other public CAs), a Thales Luna Cloud HSM, TLS endpoints on your
networks, and Windows certificate stores including TPM-backed keys. It answers four questions in one place: what was
issued, where is it installed, where is its private key, and what needs attention today. It also audits AD CS for
known attack paths (with SOC 2 evidence), hunts for certificate, key and credential abuse in Microsoft Defender, Entra,
AWS CloudTrail and Google Cloud audit logs (mapped to MITRE ATT&CK), tests revocation and chains live, tracks
revocation tickets, and runs closed-loop renewals in which the new private key never leaves the target computer's TPM. It is for PKI engineers and operators who own
certificate lifecycle, including someone who has just been told "you own certificate management".

![c360 New hire page (local render with fictional Contoso data)](docs/images/c360-newhire.png)

*All screenshots are rendered locally from a fictional demo inbox (`tools/make-demo-inbox.mjs`, contoso.example names).*

**Live demo:** https://certificates-360.sectechtalk.com (read only, fictional data, rebuilt daily; see "Public demo site" below).

## What c360 changes, and what it never does
- **Looking never changes anything.** Every Inventory, Hardening and Tests page is read-only. Collectors only read; tests only
  download CRLs and issuer certificates and send OCSP requests.
- **One page acts: Renewals.** When you press Renew, the target computer (not c360) makes a new key in its own TPM,
  sends a CSR, and installs the issued certificate next to that key. c360 never makes, sees or exports a private key.
- **A person issues.** c360 never submits a CSR to a CA, never revokes and never writes to a ticketing system. Sending
  the CSR to the CA stays a person's step.

## Pages
Every page opens with **About this page**: what you are looking at, how to use it, worked examples and why the page
exists, written for someone who has just been handed certificate management. Every button shows it is working: a
button that waits on the server shows a spinner and its own wording ("Refreshing…"), cannot be pressed twice, and
puts any error next to itself, and the status line at the top names what is running.

**The left menu** has seven sections (New hire, Orientation, Inventory, Hardening, Detect and respond, Changes,
Tests); press a section header to fold it away or open it again. Above them, the **360 app switcher** jumps to the
other 360 apps (Entity 360, Remediation 360, HeatMap 360, Federation 360, Exchange 360) when their addresses are set in
`public/360-apps.js`.

**Favorites and hiding the menu:** press **Add to favorites** (the star next to the page title) to keep a page in the
**Favorites** list at the top of the left menu; press it again to remove it. **Hide menu** in the top bar hides the left
menu and shows your favorites as a row of links under the top bar; **Show menu** brings it back. Both are remembered in
that browser (`public/favorites.js`).

### New hire
- **Start here** (the page c360 opens on): what c360 is, a first-hour walk through the pages that matter most, and what
  each menu section is for.
- **Project setup**: how c360 runs on the Docker host, the commands to update it and check that it is healthy, the
  fictional-data demo, and what each part needs (Docker, sign-in, https, the Luna partition, collectors, tests).
- **Feature requests**: opens the Remediation 360 ticket form with Certificates 360 already chosen, so anyone signed in
  can ask for a change with their own sign-in (no extra role needed).

### Orientation
- **New hire guide**: what needs you today (expiring certificates, open revocation requests, BAD grades, shadow certificates, failing
  collectors, renewals waiting on you), each with a button to the page that shows the detail.
  What the job is, how often to look at each part, and a plan for the first week, written from the live inventory.

### Inventory
- **Expiry**: every certificate from every collector, soonest first, in bands (7, 30, 60, 90 days), with how it renews
  (ACME, Windows auto-enrollment or Manual), where it is installed and which certificate replaced it. History
  (revoked, replaced, expired and installed nowhere) is hidden unless you ask for it.
- **Posture**: one grade per certificate (OK, WARN, BAD), the worst of its checks: expiry, key size, SHA-1, private key
  in software or exportable, one certificate on several machines, lifetime, and **47-day readiness** (CA/Browser Forum
  ballot SC-081: public TLS certificates drop to 200, then 100, then 47 days, so every public certificate renewed by
  hand is flagged). Also counts RSA and ECC keys as the post-quantum migration list.
- **Issued**: every certificate a provider issued, from the CA's own records (AD CS, EJBCA, OpenBao, AWS Private CA,
  DigiCert CertCentral, Sectigo Certificate Manager) or from CT logs for public CAs: status, issuer, expiry, where the key lives (HSM, TPM, smart card, software) and how
  many places it is installed.
- **HSM**: one row per Luna key pair with its HSM attributes (extractable, sensitive, local), every certificate made
  from that key, and whether the certificate is also stored on the partition.
- **Allocations**: every place a certificate is installed or stored (computer, store, file, HSM partition, Kubernetes
  secret, TLS endpoint, AWS ACM, Google Cloud load balancer or Certificate Manager). A certificate in two or more places is flagged **shared**: one compromise or one expiry hits
  all of them.
- **Discovery**: shadow certificates (live public certificates for your domains in the CT logs that no collector can
  account for, or from a CA you don't use) and a TLS sweep of the networks and ports you configure (handshake only).
- **Secrets**: every secret c360 can see, with where it lives, when it expires or last changed, and how to rotate it:
  SecretManagement vaults and secret files on the Docker host, Azure Key Vault, Entra app registration credentials,
  AWS Secrets Manager and Google Cloud Secret Manager.
  Names, locations and dates only: no secret value is ever read, sent or shown.
- **Collectors**: each data source, grouped, with when it last ran, on which computer, what it returned, and errors in
  plain words (for example a Key Vault that does not exist yet, or a ServiceNow instance that is still waking up and
  is retried before it counts as a failure). **Run collectors now** starts a collection immediately instead of waiting
  for the hourly schedule. Collectors built from a vendor's documentation but not yet run against a live account
  (DigiCert, Sectigo) carry the label "Not tested against a live account". The page ends with a guide to adding a new
  collector.
- Every grid has spreadsheet-style column menus (sort, text search, checkbox filters). Windows device certificates
  (Entra device registration, Intune MDM) renew themselves and are hidden by default.

### Hardening
- **AD CS hardening**: a read-only audit of Active Directory Certificate Services. Every certificate template is checked
  against the known AD CS attack paths (ESC1-ESC4, ESC9, ESC13, ESC15), the CA against ESC6, ESC7, ESC8, ESC11 and
  ESC16, and the PKI objects in Active Directory against ESC5. Each finding says who can use it (anyone, or a named
  group to review), how to fix it, the reference and MITRE ATT&CK T1649. A second table is the Microsoft KB5005413 NTLM
  relay checklist per CA (HTTPS only, Extended Protection required, NTLM off, NTLMv1 refused, encrypted RPC requests).
  **Download SOC 2 evidence** exports every finding and check as JSON with a SHA-256 over the evidence, or as CSV.
  Data comes from `tools/Invoke-C360AdcsAudit.ps1` (see "AD CS hardening audit" below).
  **Locksmith cross-check**: the same audit runs the free Locksmith tool inside the CA in Mode 2 (find and list only) and
  the page lines its rows up against c360's findings: both agree, Locksmith only (look first), c360 only, or one tool
  checks this.
- **Issued certificates review**: every certificate each CA issued (valid, or expired in the last 30 days), read from the CA
  database view and flagged when it came from a risky template, names someone other than its requester, carries a SAN
  request attribute, was requested on behalf of someone else, is a logon certificate for a privileged account, or lacks
  the SID extension.
- **CA hierarchy and health**: roots and issuing CAs per forest (every CA, also when one forest has two or more), CA certificate and CRL expiry, every CDP / AIA / OCSP
  address fetched from the CA, key storage provider, CA roles and role separation, CA and Windows audit settings.
- **Findings and audit report**: one tracker for all AD CS findings (owner, exact fix, status, first seen, closed date
  set only when a newer audit no longer finds it), a daily trend chart, a printable SOC 2 report
  (`/api/adcs/report.html`) and a hashed evidence pack (`/api/adcs/evidence-pack.zip`).
- **AD CS targets**: the CAs the audit reads (`data/tests/adcs-targets.json`). Add a CA from the page (VM name, vault
  secret name, owner); the scheduled task "c360 AD CS audit" runs every 15 minutes and audits each target once a day,
  or within 15 minutes of being added or of Run now. Passwords stay in the vault on the Docker host.
- **Risk trend**: one risk register across AD CS findings, certificate posture, certificate expiry and Detections
  alerts; open risk per day by area (AD CS history back-filled from the tracker), a weighted risk score and its 30-day
  change, items opened and closed per week, time to closure against fix-by targets (critical 7, high 30, medium 90,
  low 180 days), the age of open items, a printable SOC 2 report (`/api/risk/report.html`) and a hashed evidence pack
  (`/api/risk/evidence-pack.zip`). Read-only; state in `data/tests/risk-trend.json`.
- **PQC readiness**: scores every certificate provider and TLS service against the NSA advisory PP-26-4956
  "Immediate Actions to Push Toward Post-Quantum" (December 2026) and CNSA 2.0 / CNSA 1.0. Per provider: the key types
  it can issue today, classical and post-quantum (ML-DSA, ML-KEM), from the vendor's documentation with source and date,
  what it actually issued here by NSA class, and CA keys against the NSA root rule (RSA 3072 or P-384). Per endpoint
  (provider APIs, AD CS web enrollment, the Luna DPoD service, every TLS sweep hit, the names on live public
  certificates, plus `pqc.endpoints` in the
  container config): a live check of TLS versions, cipher suites and key exchange groups, including the RFC 10024
  hybrids (X25519MLKEM768, SecP384r1MLKEM1024) and ML-KEM-1024. The check only sends TLS ClientHellos (an empty
  key_share forces a HelloRetryRequest naming the group, so no ML-KEM key is ever made), runs daily and on
  "Run the PQC check now"; result in `data/tests/pqc-scan.json`. `C360_LUNA_SERVER` overrides the DPoD host name read
  from `Chrystoki.conf`. The page also lists the Executive Order 14412 deadlines (2030-12-31 key establishment,
  2031-12-31 signatures) and grades classical-only 256-bit curves (P-256, X25519, Ed25519) as Warn since the
  2026-12-02 ONCD/NSA/CISA statement; ML-KEM hybrids keep their grade.
- **Post-quantum AD CS checks** (in CA health, from the same AD CS audit run): for an ML-DSA CA, the Windows build
  (Windows Server 2025 with KB5087539 or later), ML-DSA-87, hash NoHash, two tiers under an ML-DSA root, and that it
  publishes ML-DSA templates only; for each ML-DSA template, Microsoft's rules (Purpose Signature, no Key Encipherment
  or Key Agreement, no EFS or Secure Email EKU, template version 3+, ML-DSA-87, NoHash). A classical CA that publishes
  an ML-DSA template is flagged too. A software key on an ML-DSA CA is a note, not a finding, because Microsoft
  documents only the Software Key Storage Provider for ML-DSA.
- **PQC readiness: safe TLS cipher suites and key exchange groups**: every suite and group that IANA, Mozilla (6.0),
  NIST SP 800-52r2, BSI TR-02102-2 (2026-01) or NSA CNSA still recommend, with each source's verdict as a column and a
  0-100 safety score averaged from them (plus the SSL Labs cipher strength score for suites). Data and scoring in
  `public/ciphers.js`. The Certificate providers table filters on single key types and algorithms.
- **Why not convert a CA to PQC**: why an existing RSA or ECDSA AD CS CA cannot be switched to ML-DSA (no in-place
  migration, Windows Server 2025 with KB5087539 or later, an ML-DSA root for the whole chain, client support, signature-only
  templates), the options, and the plan: a new ML-DSA hierarchy next to the classical one. Lists every CA read from AD CS
  with its key and whether it is already post-quantum. Content in `public/pqcplan.js`.

### Detect and respond
- **Detections**: hunting rules for certificate, private key and app credential abuse, each mapped to MITRE ATT&CK:
  private key exported to a file (certutil -exportPFX, Export-PfxCertificate), certificate theft or forgery tools
  (Mimikatz crypto::, Certify, Certipy, SharpDPAPI, ForgeCert), root certificate added to a trust store, key files
  written, certutil used as a downloader, new secrets or certificates on Entra apps and service principals, domain
  federation changes, and public certificates for your domains that nobody accounts for. The rules run read-only
  against Microsoft Defender advanced hunting (KQL through Microsoft Graph `runHuntingQuery`, included with Defender
  for Endpoint P2, no SIEM needed), the Entra audit log and c360's own inventory, and look back one day on every
  collection. Each alert has the evidence, why it matters, likely false positives and what to do; people set a status
  (False positive and Resolved need a note) and tune noisy rules with **Suppress similar** (a reason is required and
  it ends on its own). A MITRE ATT&CK coverage grid shows which techniques are watched. One-time setup:
  `tools/Grant-C360DetectionsAccess.ps1 -Apply` gives the collector app the read-only Graph permissions
  `ThreatHunting.Read.All` and `AuditLog.Read.All`; until then only the inventory rules run.
  Cloud rules: AWS (A1 secret value read by a person, A2 new IAM access key or signing certificate, A3 KMS key
  scheduled for deletion or disabled or secret deleted, A4 ACM private key exported, A5 root sign-in or console
  sign-in without MFA) from CloudTrail event history, and Google Cloud (G1 service account key created, G2 powerful
  role or secret access granted, G3 secret deleted or version destroyed, G4 load balancer certificate added or
  swapped) from Admin Activity audit logs. They run once AWS or Google Cloud is connected (see below).

### Changes
- **Renewals**: closed-loop renewal of a certificate c360 already knows. Stages: waiting for the CSR, waiting for you
  to submit it to the CA, issued and waiting for the computer to install it, installed (loop closed). Afterwards c360
  shows the new certificate on that computer with its TPM key, and the old one as Replaced. How the target computer
  takes part, with nobody sitting at it:
  1. **Renewal agent** (scheduled task "c360 renewal agent", `tools/Request-C360Renewal.ps1 -Install`): runs as SYSTEM
     every 10 minutes and at startup, asks c360 for renewals meant for that computer, makes the TPM key, sends the
     CSR, installs the issued certificate and reports back. A new agent does nothing until you press **Trust** on the
     Renewals page, and a trusted agent can only act on renewals for its own computer. `-Check` prints PASS/FAIL lines;
     `-Remove` uninstalls it.
  2. **Microsoft Defender for Endpoint Live Response** (`tools/Invoke-C360Defender.ps1`): installs the agent on an
     onboarded computer or runs it now, from the Docker host. One-time setup: `tools/Register-C360DefenderApp.ps1`
     checks the Defender licence (Live Response needs Defender for Endpoint Plan 2 or Defender for Business) and
     creates a read-and-Live-Response app registration whose secret goes straight into the SecretManagement vault.
     The c360 container never holds these rights.
  3. **By hand**: the one-time command shown when the renewal is created, run on the target computer.
- **Revocations**: "Certificate Revocation" requests read from ServiceNow (one read-only GET), each matched to its
  certificate by serial number, with the blast radius (where it is installed, shared, other live certificates on the
  same key). After the CA revokes it, "Prove" downloads the CRL and asks the OCSP responder; "Copy evidence" gives
  text for the ticket. ServiceNow is optional: `C360_SERVICENOW=off` in `.env` leaves it out of the host task and
  removes the last ServiceNow result, so the page and the Collectors page show no stale error.
- **Change requests**: new certificates are requested in a separate change tool (Remediation 360), which is not part
  of this repository. This page explains the hand-off.

### Tests (synthetic transactions)
- **Certificate test**: pick any certificate c360 holds in full and a script (everything, CRL, AIA, OCSP or Windows).
  It downloads each CRL and delta CRL, checks freshness and signature and looks up the serial; fetches the AIA issuer
  and builds the chain; sends a real OCSP request; shows the extensions; and gives ready-to-run PowerShell for that
  certificate. The Windows script hands the certificate to a runner on the Windows host (`certutil -verify -urlfetch`,
  machine-context chain build with online revocation, and where each chain certificate sits in the trust stores).
- **Issuer tests**: one button per issuer: AD CS (CRL, delta CRL, AIA and OCSP end to end), OpenBao / Vault (health,
  CA certificate, CRL, ACME directory), Let's Encrypt (ACME directories and the ARI renewal window, RFC 9773).
- **Troubleshooting**: the ten standard certificate troubleshooting steps (validity and clock, name in SAN, chain,
  trust, CA validity, CRL, OCSP, revoked, binding, what Windows says), each tied to the test that automates it and
  to what to do when that check fails.

## Screenshots
| | |
|---|---|
| ![Expiry](docs/images/c360-expiry.png) | ![Posture](docs/images/c360-posture.png) |
| *Expiry: soonest first, by band* | *Posture: grades and 47-day readiness* |
| ![Issued](docs/images/c360-issued.png) | ![HSM](docs/images/c360-hsm.png) |
| *Issued: every certificate from every provider* | *HSM: key pairs and their certificates* |
| ![Allocations](docs/images/c360-allocations.png) | ![Discovery](docs/images/c360-discovery.png) |
| *Allocations: shared certificates across computers* | *Discovery: shadow certificates and the TLS sweep* |
| ![Renewals](docs/images/c360-renewals.png) | ![Revocations](docs/images/c360-revocations.png) |
| *Renewals: closed loop, key made in the target's TPM* | *Revocations: tickets matched to certificates* |
| ![Collectors](docs/images/c360-collectors.png) | ![Troubleshooting](docs/images/c360-troubleshooting.png) |
| *Collectors: sources grouped by type* | *Troubleshooting: ten steps, each tied to a test* |

## Architecture
```
 each computer                                  the c360 container (Docker host)
 collectors\Invoke-C360Collect.ps1 ──writes──▶  data\inbox\<source>-<COMPUTER>.json ──▶ /api/inventory ──▶ dashboard
 (read-only, one envelope per source)                                                    (http://localhost:3360)
```
- Node 22 + Express (`server/`), static UI (`public/`). Runtime dependencies: Express and a vendored Entra scan
  package (`vendor/`, MIT). Certificate, CRL and OCSP parsing use Node's crypto plus a small DER reader
  (`server/pkix.mjs`).
- **One container** (Debian, PowerShell 7, Posh-ACME, Thales Luna Linux client) runs the dashboard and, hourly, the
  collectors `pkilab` (lab inventory bridge), `luna`, `ct`, `file`, `tlsscan`, `entra`, `keyvault`, `awscloud`,
  `gcpcloud`, `detections`, `digicert` and `sectigo` (`C360_COLLECT_SOURCES` picks them). It also runs the daily PQC
  TLS check and keeps the AD CS findings tracker and the risk register.
- **Windows host**: scheduled tasks, because a Linux container can't see Windows stores or the host's vault.
  `c360 windows collector` (hourly) runs `windows` (certificate stores and TPM keys), `servicenow` (revocation
  requests; leave it out with `C360_SERVICENOW=off` in `.env`) and `secrets` (vault and secret-file names). `c360 host tests` (every 2 minutes) answers Windows test
  requests through two folders. `c360 AD CS audit` (every 15 minutes) audits each CA on the AD CS targets list once a
day. No listener, no remoting.
- **Target computers** for renewals run the renewal agent (or Defender Live Response runs it). They call c360 over
  HTTP; c360 never connects to them.
- **Collectors write JSON envelopes** (`c360.envelope/1`) into an inbox folder. The server keeps the newest envelope
  per source and computer, merges certificates seen in several places by SHA-256 fingerprint, and links each
  certificate to its key by the SHA-256 of the public key (SPKI). One key can back many certificates (renewals), and
  a key can exist with no certificate at all.
- Data model, envelope format and design notes: [docs/DESIGN.md](docs/DESIGN.md).

| Source | What it reads | Keys? |
|---|---|---|
| `pkilab` | a lab inventory JSON file, split into adcs, ejbca, openbao, kubernetes, aws, azure, endpoint | no |
| `luna` | Luna partition objects via `cmu`: key pairs with HSM attributes, certificate objects | yes, `hsm` |
| `ct` | Cert Spotter issuances for your domains (how Let's Encrypt certificates are listed; it has no list API) | links by public key |
| `file` | certificate files, for example the Posh-ACME folder | via `keyHint` |
| `tlsscan` | the certificate each TLS endpoint presents, for the networks and ports you configure (handshake only) | no |
| `windows` | `Cert:\LocalMachine\My`, `Cert:\CurrentUser\My`, and where each private key lives (TPM, smart card, software) | yes |
| `entra` | Entra app registrations and their certificate and secret credentials (names and dates, read-only Graph) | no |
| `keyvault` | Azure Key Vault secret, key and certificate names and dates (Key Vault Reader) | no |
| `secrets` | SecretManagement vault entries and secret files on the host (names and dates, never values) | no |
| `servicenow` | "Certificate Revocation" requests (one read-only GET) | no |
| `awscloud` | AWS ACM certificates, Secrets Manager secret names, customer-managed KMS keys (read-only IAM user) | no |
| `gcpcloud` | Google Cloud Certificate Manager and load balancer certificates, Secret Manager secret names (viewer roles) | no |
| `digicert` | DigiCert CertCentral: certificates on issued and revoked orders (Services API, GET only; off until the vault holds `digicert-api-key`). Built from DigiCert's API docs, **not yet tested against a live account** | no |
| `sectigo` | Sectigo Certificate Manager: issued, revoked and expired SSL certificates (SCM REST API, GET only; off until the vault holds `sectigo-secret`). Built from Sectigo's API docs, **not yet tested against a live account** | no |
| `adcsaudit` | AD CS templates, CA flags and permissions, PKI container ACLs, web enrollment, issued certificates, CA health (`tools/Invoke-C360AdcsAudit.ps1` on the Windows host, read-only) | no |
| `detections` | Defender advanced hunting (KQL), the Entra audit log, AWS CloudTrail and Google Cloud audit logs for certificate, key and credential abuse (read-only) | no |

## Security model
- **Read-only collectors.** Collectors never create keys, import objects, restart services or change a CA.
- **Private keys stay put.** Renewal keys are created inside the target computer's TPM (Microsoft Platform Crypto
  Provider, not exportable). c360 stores only CSRs and certificates.
- **No secrets in git or in the image.** Secrets (Luna Crypto Officer password, Entra and Defender app secrets) live
  in PowerShell SecretManagement on the host and reach the container as Docker secret files. They are never printed
  or logged. The HSM client bundle is mounted read-only at run time. `.env`, site config, keys, `.pfx` files and HSM
  client files are excluded by `.gitignore` and `.dockerignore`.
- **HSM lockout guard.** Ten wrong Crypto Officer logins lock a Luna partition role, so the luna collector stops on the
  first `CKR_PIN_INCORRECT` and never retries.
- **No remoting.** Each computer runs its own collectors and agent and writes outward. No PowerShell remoting, WinRM
  or SSH. Defender Live Response is Microsoft's own channel to onboarded devices.
- **Renewal agents are trusted by hand.** A new or reinstalled agent opens nothing until someone presses Trust, and a
  trusted agent sees only its own computer's renewals.
- **Sign-in with MFA, on by default.** Every page and API needs a Microsoft Entra ID sign-in that used multifactor
  authentication, by a member of one group, in your tenant. Until that is set up c360 shows nothing (fail closed).
  See [Sign-in](#sign-in-entra-id-with-mfa).
- **Read-only mode.** `C360_READONLY=1` answers only GET and HEAD; the public demo uses it.
- **Local by default.** The dashboard binds to 127.0.0.1. LAN access is an explicit `.env` setting, meant to be paired
  with a firewall rule limited to the local subnet, and with https so people can sign in by the LAN address.
- Strict Content-Security-Policy (`default-src 'self'`), no inline scripts, `frame-ancestors 'none'`. The container
  runs as the non-root `node` user.

## Getting started

### Try it with fictional data (no secrets, no HSM)
With Docker (any OS), from a fresh clone:
```powershell
docker compose -f compose.demo.yaml up -d --build      # http://localhost:3360
docker compose -f compose.demo.yaml down               # removes it
```
Or with Node 22 only:
```powershell
npm ci
node tools/make-demo-inbox.mjs demo-inbox
$env:C360_INBOX = "$PWD\demo-inbox"; $env:C360_HOST = 'HOST01'; npm start   # http://localhost:3360
```
Check: `Invoke-RestMethod http://localhost:3360/api/health` returns `ok : True` and host `HOST01`. The demo runs no
collectors, so nothing is read from your network.

The demo is the only setup without sign-in (`C360_AUTH=demo` in `compose.demo.yaml`, accepted only together with the
fictional data); a banner on every page says so.

### Public demo site (GitHub Pages)
The live demo is static files, not a running c360: `tools/build-static-demo.mjs` builds the fictional demo inbox, asks
an in-process c360 (read only) for every answer the dashboard reads, and writes those answers next to the `public/`
files. `.github/workflows/pages.yml` runs it on every push and daily (so "days left" stays current) and publishes it
with GitHub Pages. There is no server, no collector, no secret and no connection to any real network behind it, and
every button that would change something answers "read-only public demo".
- Try the build: `npm ci; node tools/build-static-demo.mjs _site`, then serve `_site` with any static web server.
- Read-only mode also works for a running container: `C360_READONLY=1` (with `C360_DEMO=1`, `C360_AUTH=demo`) answers
  only GET and HEAD.
- In a fork: Settings > Pages > Source: GitHub Actions, and change the repository name in the `if:` line of
  `pages.yml`. GitHub pauses scheduled workflows after 60 days without a commit; Actions > pages > Enable resumes it.

### Sign-in (Entra ID with MFA)
c360 signs people in with Microsoft Entra ID (OpenID Connect) and lets them in only when all of this is true:
- the ID token is signed by your tenant and issued to your c360 app (`C360_AUTH_TENANT_ID`, `C360_AUTH_CLIENT_ID`);
- the sign-in used **multifactor authentication**: the token's `amr` claim contains `mfa`. A Conditional Access
  policy asks for the second factor; c360's own check refuses a sign-in without one even if that policy is off;
- the person is in the c360 group (`C360_AUTH_GROUP_ID`), and the enterprise app has "Assignment required" on.

There is no client secret: Entra posts the ID token to `/auth/callback` (form_post) and c360 checks it against the
tenant's published signing keys. A signed, HttpOnly session cookie lasts 8 hours (`C360_SESSION_HOURS`). Machine
callers keep their own credentials (renewal agents, one-time renewal tokens). The c360 tools on the Docker host
(`Submit-C360Renewal.ps1`, `Invoke-C360Defender.ps1`) send the key c360 writes to `data/csr/host-tools.key` on first
start. `/api/health` answers only `ok`.

Set it up in your own tenant, on the Docker host, in PowerShell 7 (Global Administrator, or Application Administrator
plus Conditional Access Administrator):
```powershell
pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.contoso.example:3443           # check only
pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.contoso.example:3443 -Apply    # app, group, CA policy, .env
docker compose up -d
pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.contoso.example:3443           # all PASS
```
It creates the app registration "Certificates 360 sign-in" (ID tokens, `amr` optional claim, groups claim, admin
consent for openid and profile), the security group `c360-users` with you in it, the Conditional Access policy
"C360 - Require MFA", and writes `C360_AUTH`, `C360_AUTH_TENANT_ID`, `C360_AUTH_CLIENT_ID`, `C360_AUTH_GROUP_ID` and
`C360_PUBLIC_URL` into `.env` (none of them is a secret). Without Entra ID P1 it skips the policy and the group
assignment with a warning; c360 still refuses any sign-in without MFA.

**https is required beyond localhost.** Microsoft returns a sign-in only to an `https://` address, or to
`http://localhost`. Without `-PublicUrl`, sign-in works at http://localhost:3360 on the Docker host only. To sign in
from other computers, put `cert.pem` (certificate plus chain) and `key.pem` in `C360_TLS_DIR` (default `local/tls`):
c360 then also serves https on port 3443 (`C360_HTTPS_PORT`). Use a certificate whose name or IP address matches
`C360_PUBLIC_URL`, from a CA those computers trust. Plain http on 3360 stays for renewal agents and the host tools; a
browser that opens it is sent to `C360_PUBLIC_URL`, and the session cookie never travels over http.

The simplest trusted certificate for that is Let's Encrypt on a name in your own DNS zone that points at the Docker
host's LAN address. `tools/Invoke-C360LanTls.ps1` does it in one go (GoDaddy DNS API, DNS-01, so c360 is never
reachable from the internet): A record, certificate (EC P-384, the CNSA 1.0 curve), `cert.pem`/`key.pem` in
`C360_TLS_DIR`, and a daily renewal task. c360 starts https within a minute of the certificate arriving and loads renewed certificates without a restart.
```powershell
pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360.example.com -Address 192.0.2.10           # checks only
pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360.example.com -Address 192.0.2.10 -Apply    # DNS, certificate, task
pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.example.com:3443 -Apply
```
Later, `-CheckOnly` prints PASS/FAIL lines only. To move c360 to another name, run `-Apply` again with the new
`-HostName`: once the new certificate works it deletes the old name's A record (only while it still points at the
same address) and its order, and saves the new name for the renewal task. Then drop the old sign-in address:
```powershell
pwsh -File .\tools\Invoke-C360LanTls.ps1 -CheckOnly
pwsh -File .\tools\Invoke-C360LanTls.ps1 -HostName c360-lan.example.com -Apply
pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360-lan.example.com:3443 -RemoveUrl https://c360.example.com:3443 -Apply
```
The A record is public DNS: the name and the private address are visible to anyone who looks them up. Some routers
drop public names that resolve to private addresses (DNS rebinding protection); allow your zone there if the name
does not resolve on the LAN.

Modes (`C360_AUTH`): `entra` (default), `demo` (demo data only), `none` (no sign-in, answers loopback and private
addresses only, for a lab on a trusted LAN; a banner on every page says so). Anything else, or `entra` with a missing
ID, refuses every page.

### Run with Docker (Windows host, Docker Desktop)
The full setup (`compose.yaml`) expects a Thales Luna partition: `Initialize-C360Host.ps1 -Apply` stops unless your
SecretManagement vault holds `luna-co-pin`, and `docker compose up` needs the secret files it writes.
```powershell
Copy-Item .env.sample .env                                                 # host name, folders, LAN IP, vault, CA submit settings
Copy-Item config\c360.container.sample.json config\c360.container.json     # CT domains, Luna partition, TLS sweep, renewal paths, test URLs
pwsh -NoProfile -File scripts\Initialize-C360Host.ps1                       # dry run: shows what it will do
pwsh -NoProfile -File scripts\Initialize-C360Host.ps1 -Apply                # secret files, Windows tasks, data folders
docker compose up -d --build
```
Then set up [sign-in](#sign-in-entra-id-with-mfa) (`tools/Register-C360SignIn.ps1 -Apply`, then `docker compose up -d`).
Check: `docker ps --filter name=c360` shows **healthy**, and http://localhost:3360 asks you to sign in. Collectors run
every hour (`C360_COLLECT_MINUTES`).

**Keep it running.** `compose.yaml` sets `restart: unless-stopped` and the image has a health check, so c360 comes
back whenever Docker starts. On a Windows host with Docker Desktop, turn on "Start Docker Desktop when you sign in"
and make sure the account that runs it signs in after a restart (or c360 stays down until someone does). To update:
`git pull`, then `docker compose up -d --build`, then check that `docker ps --filter name=c360` shows **healthy**.

**Move c360 to another Docker host.** The image never holds secrets or the Luna client; they live on the host. Two
scripts carry them over in one encrypted file (AES-256-GCM, key from a passphrase you type on both computers; nothing
is printed but names and counts):
```powershell
# old host, c360 folder: vault secrets, .env, config, Luna client, Posh-ACME, TLS and lab-inventory folders, datapwsh -NoProfile -File tools\Export-C360Move.ps1 -Path 'D:\move\c360-host.c360bundle'
# new host, c360 folder (git pull first): restores them, points .env at .\local\, deletes the bundle
pwsh -NoProfile -File tools\Import-C360Move.ps1 -Path 'D:\move\c360-host.c360bundle'
pwsh -NoProfile -File scripts\Initialize-C360Host.ps1 -Apply
docker compose up -d --build
```
Then stop c360 on the old host (`docker compose down`) and remove its two scheduled tasks, so two hosts don't
collect at once. If the bundle went through a synced drive, empty that drive's trash.

Site-specific values never live in the code: `.env` and `config/c360.container.json` hold them and are never
committed. The `renewal` block of the container config sets what the Renewals page tells people to run: `serverUrl`
(how other computers reach c360), `agentScript` (where they find `Request-C360Renewal.ps1`, for example a share),
`hostRepo` (the c360 folder on the Docker host) and `adcs` (CA and template).

Let's Encrypt from the container (interactive DNS-01, staging first; the private key stays wherever the CSR was made):
```powershell
docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/<name>.csr
docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/<name>.csr -Production
```

### Let's Encrypt for public web apps on Azure Container Apps
`tools/Invoke-C360PublicTls.ps1` runs on the Docker host and gives each public app a Let's Encrypt certificate that
renews itself: an EC P-384 key, DNS-01 through the GoDaddy DNS API (Posh-ACME), PFX uploaded to the Container Apps environment and
bound to the host name, then a daily scheduled task renews, rebinds and removes the old copy. GoDaddy access is a Classic key/secret by default (stored with its date, warned after a
year), or with `-UsePat` a Personal Access Token limited to `domains.domain:read` and `domains.dns:update` (Posh-ACME
4.34+ `GoDaddyV3` plugin), stored with its expiry date so the Secrets page shows when to replace it. The certificates land in
the Posh-ACME folder c360 already reads, so they appear on the Expiry page. Azure access for renewals is its own app
registration with a custom role that can only upload certificates and bind host names; its secret and the GoDaddy key
live in the SecretManagement vault.
```powershell
pwsh -File .\tools\Invoke-C360PublicTls.ps1 -Hosts 'app.example.com=my-container-app'          # checks, changes nothing
pwsh -File .\tools\Invoke-C360PublicTls.ps1 -Hosts 'app.example.com=my-container-app' -Apply   # DNS, certificate, bind, task
pwsh -File .\tools\Invoke-C360PublicTls.ps1 -CheckOnly                                         # later: PASS/FAIL only
```
**EC P-384 for every Let's Encrypt certificate** (both scripts, CNSA 1.0 and NSA PP-26-4956): new orders use
`ec-384`. An order made earlier on another key type (for example EC P-256) moves to P-384 at its next due renewal;
Posh-ACME cannot change an order's key type, so that renewal is a new order under the same name. `-Force` switches it
now. Until then the script logs "order key is ec-256; it moves to EC P-384 at its next renewal".

An app that is not deployed to Azure yet is reported as SKIP; `host.name=hold` keeps a name on the list without
publishing anything (for an app that has no sign-in yet). Run `-Apply` again when either changes.

### Renewal agent on a target computer
In an elevated Windows PowerShell on the target computer (5.1 or 7):
```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Request-C360Renewal.ps1 -Install -Server http://<c360 host>:3360
powershell -ExecutionPolicy Bypass -File C:\ProgramData\c360\agent\Request-C360Renewal.ps1 -Check
```
Then press **Trust** for that computer on the Renewals page. Or, from the Docker host through Defender Live Response:
```powershell
pwsh -File .\tools\Register-C360DefenderApp.ps1            # licence check + what it would do; -Apply creates the app
pwsh -File .\tools\Invoke-C360Defender.ps1 -Check -Computer <name>
pwsh -File .\tools\Invoke-C360Defender.ps1 -Publish
pwsh -File .\tools\Invoke-C360Defender.ps1 -Install -Computer <name>
```
Submitting the CSR to your CA stays manual: the Renewals page shows the command to run on the Docker host, either
`tools/Submit-C360Renewal.ps1` for AD CS or `New-C360LetsEncryptCert.ps1` in the container for Let's Encrypt.
For AD CS, certreq submits over the network to `C360_CA_CONFIG` ("host\CA name") as `C360_CA_ADMIN_USER`. With that
login in the vault (`C360_CA_ADMIN_SECRET`) it starts like `runas /netonly` without typing; otherwise runas asks for
the password. The CA chain is built on the Docker host from the certificates' AIA addresses and `C360_CA_FILES_DIR`.
When the CA runs as a Hyper-V VM on the Docker host (`C360_CA_VM`), it submits inside that VM instead.

### AD CS hardening audit
On the Docker host, in PowerShell 7, from the c360 folder:
```powershell
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Server ca01.contoso.example   # one CA now, over the network
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1                                # every target in the list
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Install                       # plus the task "c360 AD CS audit": every 15 min, each CA once a day after 04:23
```
Add each CA on the page **AD CS targets** with its server name (full DNS name) and the vault secret that holds its
login. The audit changes nothing. It reads three ways, chosen per target:

- **Over the network** (default; the Docker host may be outside the domain). The reads run in a process whose network
  logons use the target's login, like `runas /netonly` but without typing a password: certificate templates,
  enrollment services and PKI container permissions over LDAP; the CA's policy and interface flags, permissions, key
  storage and CRL schedule over remote registry; CRL files from the `CertEnroll` share; issued certificates from the
  CA database through the CA's own interface; web enrollment and the enrollment web services with one unauthenticated
  HTTP and HTTPS request each. No remoting, and nothing runs on the CA.
- **Hyper-V VM on the Docker host** (`C360_CA_VM`, `C360_CA_ADMIN_USER`, `C360_CA_ADMIN_SECRET` in `.env`): the same
  reads inside the VM over PowerShell Direct, plus IIS settings from `appcmd list` and the audit policy from `auditpol`.
  Needs PowerShell 7 as administrator.
- **`-Local`** on a domain-joined CA server: the same reads there.

#### Audit over the network: setup

The login can be a read-only domain account; it needs no admin rights anywhere.

**Step 1. Let the account read the CA's registry remotely**
Machine: **the CA server** · Shell: **Windows PowerShell 5.1, Run as administrator** · Folder: any

Save the current permissions first (for undo):

```powershell
(Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg').Sddl | Set-Content C:\Windows\Temp\winreg-before.sddl
```

Add read for the account (this key and its subkeys only):

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg'
$acl = Get-Acl $k
$acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule('CONTOSO\svc-read', 'ReadKey', 'ContainerInherit', 'None', 'Allow')))
Set-Acl $k $acl
```

To undo: `$a = Get-Acl $k; $a.SetSecurityDescriptorSddlForm((Get-Content C:\Windows\Temp\winreg-before.sddl)); Set-Acl $k $a`.
The CA's own "Read" permission is already there: Authenticated Users have Request Certificates, which implies Read.

**Step 2. Install the Certificate Services tools on the Docker host** (the issued-certificates read needs them)
Machine: **the Docker host** · Shell: **Windows PowerShell 5.1, Run as administrator** · Folder: any

```powershell
Add-WindowsCapability -Online -Name Rsat.CertificateServices.Tools~~~~0.0.1.0
```

**Step 3. Store the login in the vault**
Machine: **the Docker host** · Shell: **PowerShell 7, not elevated** · Folder: the c360 folder

```powershell
Set-Secret -Vault c360 -Name ca-read -Secret (Get-Credential svc-read@contoso.example)
```

Use the full name (`name@domain`). A Docker host outside the domain cannot find Kerberos for a short `DOMAIN\name`;
the audit converts that form for you, but the full name is clearer.

**Step 4. Audit once, then add the target and the task**
Machine: **the Docker host** · Shell: **PowerShell 7, not elevated** · Folder: the c360 folder

```powershell
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Server ca01.contoso.example -Secret ca-read
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -Install
```

Then on the page **AD CS targets**, add the CA: server `ca01.contoso.example`, vault secret `ca-read`.

What the network audit cannot see from outside the CA: Extended Protection on IIS (the KB5005413 row shows
**Unknown**, and no ESC8 finding is raised for it alone; plain HTTP answering is still caught) and the Windows audit
policy (`auditpol`). CDP and AIA addresses are fetched from the Docker host, not from the CA. Run the audit with
`-Local` on the CA when you need those.

Locksmith cross-check: fetch the pinned Locksmith script once (it lands in `data\tools\Invoke-Locksmith.ps1`, SHA-256
checked against the value in the script, and is checked again on every run):
```powershell
pwsh -File .\tools\Invoke-C360AdcsAudit.ps1 -GetLocksmith
```
Each audit then runs it from memory (inside the CA for Hyper-V and `-Local` targets, on the Docker host for network
targets, where it needs the ActiveDirectory module there) with `-Mode 2 -Scans All` into a temp folder that
is deleted afterwards; nothing is installed on the CA. Locksmith's fix mode (Mode 4) is never used. Locksmith needs the
ActiveDirectory PowerShell module on the CA (RSAT-AD-PowerShell; it is there on a CA that is also a domain controller).
When it is missing, c360 skips Locksmith and says so on the page; it never installs RSAT. `-NoLocksmith` skips it for
one run. To move to a newer Locksmith, read its diff, then change `$LocksmithCommit` and `$LocksmithSha256` together.

More forests: list other CA VMs on the same Docker host in `.env` as `C360_ADCS_TARGETS=CA02=ca02-admin` (VM=secret
pairs, comma separated; the secret in the same vault is a PSCredential, or a password for `C360_CA_ADMIN_USER`). Each
CA writes its own `adcsaudit-<COMPUTER>-<VM>.json`, the daily task audits them all, and the page shows every forest
side by side (Forest column, per-forest audit time, one SOC 2 evidence file covering all of them).

Two or more CAs in one forest: c360 keeps the newest audit per CA server, not per forest, so a second enterprise CA no
longer replaces the first. Forest-wide findings, templates and controls show once; CA health and the issued
certificates review stay per CA, and PQC readiness lists one AD CS row per CA. CDP and AIA addresses that contain the
CA name with spaces are read whole (Windows' encoded form), so their CRL and AIA checks fetch the right address.
Signature algorithms Windows has no friendly name for show by OID, and ML-DSA OIDs show as ML-DSA-44, -65 or -87.

### AWS and Google Cloud (read-only, $0)
On the Docker host, in PowerShell 7, from the c360 folder. Each script signs you in once in the browser, creates one
read-only identity, puts its key straight into the SecretManagement vault (never shown), restarts c360 and checks the
first read:
```powershell
pwsh -File .\tools\Connect-C360Aws.ps1 -Apply    # IAM user c360-collector, inline policy c360-read-only, regions us-east-1,us-west-2 (-Regions to change)
pwsh -File .\tools\Connect-C360Gcp.ps1 -Apply    # service account c360-collector with viewer roles on all your active projects (-Projects to limit)
pwsh -File .\tools\Connect-C360Aws.ps1 -Check    # PASS/FAIL lines; the same -Check for Connect-C360Gcp.ps1
```
- **AWS** (`awscloud`): ACM certificates (public certificate and chain through `acm:GetCertificate`; the private key
  is never read and `acm:ExportCertificate` is denied), Secrets Manager secret names and dates (`ListSecrets` only;
  `GetSecretValue` is denied), customer-managed KMS keys with their rotation state, and CloudTrail event history for
  rules A1-A5. Requests are signed with Signature Version 4 in `server/aws.mjs` (no AWS SDK).
- **Google Cloud** (`gcpcloud`): Certificate Manager and load balancer SSL certificates, Secret Manager secret names
  and dates (the viewer role cannot read a value), and Admin Activity audit logs for rules G1-G4. Each call names the
  project it reads, so no billing account is needed anywhere.
- **Cost**: ACM, CloudTrail event history, Certificate Manager, Secret Manager listing and Cloud Logging reads are
  free; KMS calls stay inside the KMS free tier. Secrets Manager bills list calls at $0.05 per 10,000; c360 re-reads
  the cloud inventories every `C360_CLOUD_INVENTORY_MINUTES` (default 360), about 120 calls a month per region.
- **AWS Free plan**: the account sits in an AWS organization whose service control policy turns some services off
  (Secrets Manager among them). No IAM policy can allow those, so the script and the collector skip them and say so
  (`aws.blocked` in the envelope; Detections rules A1-A5 show off if CloudTrail is one of them) instead of failing.
- Rotate a key with `-NewKey` (the Secrets page shows that command next to `aws-c360-collector` and
  `gcp-c360-collector`).

### DigiCert and Sectigo (read-only, off until you add a key)
Both collectors read your commercial CA account and put its certificates on Issued, Expiry and Posture under the
provider name DigiCert or Sectigo. They only send GET requests (Sectigo also requests an OAuth token): nothing is
ordered, renewed, reissued or revoked. Each certificate is downloaded as PEM, so it merges with every other place c360
sees it and links to its key. They were built from the vendors' published API documentation and tested against sample
responses shaped like it, **not yet against a live account**; the Collectors page says so. Each stays off (no row, no
calls) until its secret is in the SecretManagement vault on the Docker host:
- **DigiCert CertCentral** (`digicert`): vault secret `digicert-api-key` (an API key whose role can only view orders);
  `C360_DIGICERT_REGION=us` or `eu` in `.env`. Lists issued and revoked orders and downloads each end-entity
  certificate (`pem_nointermediate`).
- **Sectigo Certificate Manager** (`sectigo`): vault secret `sectigo-secret`, plus either `C360_SECTIGO_INSTANCE` and
  `C360_SECTIGO_CLIENT_ID` (OAuth, preferred) or `C360_SECTIGO_LOGIN` and `C360_SECTIGO_CUSTOMER_URI` (header login)
  in `.env`. Lists issued, revoked and expired SSL certificates and downloads each one (`x509CO`).

After adding the secret, run `scripts\Initialize-C360Host.ps1 -Apply` (it writes the Docker secret file) and restart
the container. Which API page each call comes from is listed in [docs/DESIGN.md](docs/DESIGN.md).

### Test
```powershell
npm ci; npm test; npm run check
```
CI runs the same on every pull request, plus a parse of every PowerShell script, the public-export scrub gate
(`tools/Export-C360Public.ps1` dry run), a demo container smoke test, a dependency audit and a secret scan.
Unit tests cover certificate parsing, key linking, merging, posture grades, CRL and OCSP parsing against a generated
test PKI (`tests/fixtures/pki/make-pki-fixtures.sh`, no private keys kept), renewals and agent trust, revocation
matching, secrets, the AD CS audit rules and evidence hash, the detection rules, the AWS, Google Cloud, DigiCert and
Sectigo collectors against recorded-shape API responses, the troubleshooting map, the test API, sign-in (token checks, MFA, group, fail closed), https certificate reload,
the read-only public demo, the page guides, and that every button uses the busy feedback (`tests/busy.test.mjs`).

## Status and roadmap
- Live: Start here, Project setup, Feature requests, New hire guide, Expiry, Posture, Issued, HSM, Allocations, Discovery (CT shadow certificates and TLS sweep), Secrets,
  Collectors, Renewals (agent, Defender Live Response, manual), Revocations (read-only ServiceNow), Certificate and
  Issuer tests, Troubleshooting, AD CS hardening (ESC paths, KB5005413, SOC 2 evidence), issued certificates review,
  CA hierarchy and health (several forests, several CAs per forest), findings tracker and SOC 2 report, AD CS
  targets, Locksmith cross-check (Mode 2, read-only), Risk trend, PQC readiness (providers and TLS services against
  NSA PP-26-4956 and CNSA 2.0, safe cipher suites, EO 14412 deadlines), post-quantum AD CS checks (ML-DSA CA build and
  template rules), Why not convert a CA to PQC, Detections (Defender, Entra, CloudTrail, Google Cloud audit logs, MITRE
  ATT&CK), AWS and Google Cloud collectors (services the AWS Free plan turns off are skipped), Run collectors now,
  Windows host runner, "About this page" guides, busy feedback on every button, favorites, a menu you can hide and
  fold, the 360 app switcher.
- Built, not yet tested against a live account: DigiCert CertCentral and Sectigo Certificate Manager collectors.
- Live: Entra ID sign-in with MFA (on by default, fail closed); https on the LAN with a Let's Encrypt certificate that
  renews and reloads by itself; Let's Encrypt from the container; Let's Encrypt for public Azure Container Apps with
  automatic renewal; both Let's Encrypt tasks issue and renew on EC P-384.
- Public demo site: a read-only static build on GitHub Pages with fictional data (see "Public demo site" above).
- Next: native read-only collectors for AD CS, orphan TPM keys (no certificate), Luna public-key export so HSM keys
  link without hints.
- Later: an approval step so CA submission can be automated, other computers posting envelopes over HTTPS, expiry
  alerts into ServiceNow, ticket-driven revocation.

## License
[MIT](LICENSE).
