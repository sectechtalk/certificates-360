# c360 - Certificates 360

Certificates 360 is one inventory of **certificates, keys and secrets** across every place they live: AD CS, EJBCA,
OpenBao (Vault), Azure Key Vault, Kubernetes, public Certificate Transparency logs (Let's Encrypt and other public CAs),
a Thales Luna Cloud HSM, TLS endpoints on your networks, and Windows certificate stores including TPM-backed keys. It
answers four questions in one place: what was issued, where is it installed, where is its private key, and what needs
attention today. It also tests revocation and chains live, tracks revocation tickets, and runs closed-loop renewals in
which the new private key never leaves the target computer's TPM. It is for PKI engineers and operators who own
certificate lifecycle, including someone who has just been told "you own certificate management".

![c360 New hire page (local render with fictional Contoso data)](docs/images/c360-newhire.png)

*All screenshots are rendered locally from a fictional demo inbox (`tools/make-demo-inbox.mjs`, contoso.example names).*

## What c360 changes, and what it never does
- **Looking never changes anything.** Every Inventory and Tests page is read-only. Collectors only read; tests only
  download CRLs and issuer certificates and send OCSP requests.
- **One page acts: Renewals.** When you press Renew, the target computer (not c360) makes a new key in its own TPM,
  sends a CSR, and installs the issued certificate next to that key. c360 never makes, sees or exports a private key.
- **A person issues.** c360 never submits a CSR to a CA, never revokes and never writes to a ticketing system. Sending
  the CSR to the CA stays a person's step.

## Pages

### New hire (start page)
- What needs you today (expiring certificates, open revocation requests, BAD grades, shadow certificates, failing
  collectors, renewals waiting on you), each with a button to the page that shows the detail.
- What the job is, how often to look at each part, and a plan for the first week, written from the live inventory.

### Inventory
- **Expiry**: every certificate from every collector, soonest first, in bands (7, 30, 60, 90 days), with how it renews
  (ACME, Windows auto-enrollment or Manual), where it is installed and which certificate replaced it. History
  (revoked, replaced, expired and installed nowhere) is hidden unless you ask for it.
- **Posture**: one grade per certificate (OK, WARN, BAD), the worst of its checks: expiry, key size, SHA-1, private key
  in software or exportable, one certificate on several machines, lifetime, and **47-day readiness** (CA/Browser Forum
  ballot SC-081: public TLS certificates drop to 200, then 100, then 47 days, so every public certificate renewed by
  hand is flagged). Also counts RSA and ECC keys as the post-quantum migration list.
- **Issued**: every certificate a provider issued, from the CA's own records (AD CS, EJBCA, OpenBao, AWS Private CA)
  or from CT logs for public CAs: status, issuer, expiry, where the key lives (HSM, TPM, smart card, software) and how
  many places it is installed.
- **HSM**: one row per Luna key pair with its HSM attributes (extractable, sensitive, local), every certificate made
  from that key, and whether the certificate is also stored on the partition.
- **Allocations**: every place a certificate is installed or stored (computer, store, file, HSM partition, Kubernetes
  secret, TLS endpoint). A certificate in two or more places is flagged **shared**: one compromise or one expiry hits
  all of them.
- **Discovery**: shadow certificates (live public certificates for your domains in the CT logs that no collector can
  account for, or from a CA you don't use) and a TLS sweep of the networks and ports you configure (handshake only).
- **Secrets**: every secret c360 can see, with where it lives, when it expires or last changed, and how to rotate it:
  SecretManagement vaults and secret files on the Docker host, Azure Key Vault, and Entra app registration credentials.
  Names, locations and dates only: no secret value is ever read, sent or shown.
- **Collectors**: each data source, grouped, with when it last ran, on which computer, what it returned, and errors.
- Every grid has spreadsheet-style column menus (sort, text search, checkbox filters). Windows device certificates
  (Entra device registration, Intune MDM) renew themselves and are hidden by default.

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
  text for the ticket.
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
  collectors `pkilab` (lab inventory bridge), `luna`, `ct`, `file`, `tlsscan`, `entra` and `keyvault`.
- **Windows host**: scheduled tasks, because a Linux container can't see Windows stores or the host's vault.
  `c360 windows collector` (hourly) runs `windows` (certificate stores and TPM keys), `servicenow` (revocation
  requests) and `secrets` (vault and secret-file names). `c360 host tests` (every minute) answers Windows test
  requests through two folders. No listener, no remoting.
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
- **Local by default.** The dashboard binds to 127.0.0.1. LAN access is an explicit `.env` setting, meant to be paired
  with a firewall rule limited to the local subnet. **There is no sign-in yet, so don't expose it beyond your LAN.**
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
Check: `docker ps --filter name=c360` shows **healthy** and http://localhost:3360 opens. Run the collectors now with
`Invoke-RestMethod -Method Post http://localhost:3360/api/collect -Headers @{ 'X-C360-Request' = '1' }`.

Site-specific values never live in the code: `.env` and `config/c360.container.json` hold them and are never
committed. The `renewal` block of the container config sets what the Renewals page tells people to run: `serverUrl`
(how other computers reach c360), `agentScript` (where they find `Request-C360Renewal.ps1`, for example a share),
`hostRepo` (the c360 folder on the Docker host) and `adcs` (CA and template).

Let's Encrypt from the container (interactive DNS-01, staging first; the private key stays wherever the CSR was made):
```powershell
docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/<name>.csr
docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/<name>.csr -Production
```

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
`tools/Submit-C360Renewal.ps1` for AD CS (certreq under `runas /netonly`, you type the CA admin password; or, when the
CA runs in a Hyper-V VM on the Docker host, inside that VM with the admin login from the vault: `C360_CA_*` in `.env`)
or `New-C360LetsEncryptCert.ps1` in the container for Let's Encrypt.

### Test
```powershell
npm ci; npm test; npm run check
```
Unit tests cover certificate parsing, key linking, merging, posture grades, CRL and OCSP parsing against a generated
test PKI (`tests/fixtures/pki/make-pki-fixtures.sh`, no private keys kept), renewals and agent trust, revocation
matching, secrets, the troubleshooting map and the test API.

## Status and roadmap
- Live: New hire, Expiry, Posture, Issued, HSM, Allocations, Discovery (CT shadow certificates and TLS sweep), Secrets,
  Collectors, Renewals (agent, Defender Live Response, manual), Revocations (read-only ServiceNow), Certificate and
  Issuer tests, Troubleshooting, Windows host runner, Let's Encrypt from the container.
- Next: native read-only collectors for AD CS, orphan TPM keys (no
  certificate), Luna public-key export so HSM keys link without hints.
- Later: Entra sign-in with app roles before anything listens beyond the LAN, then an approval step so CA submission
  can be automated, other computers posting envelopes over HTTPS, expiry alerts into ServiceNow, ticket-driven
  revocation.

## License
[MIT](LICENSE).
