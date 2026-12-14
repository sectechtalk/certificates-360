# c360 design

## Entities

* **Certificate**: identified by SHA-256 of its DER (SHA-1 accepted from sources that only give a thumbprint).
  Carries every place it was seen (`observations`: collector, computer, location, status).
* **Key**: identified by SHA-256 of its SubjectPublicKeyInfo when known, otherwise by `<store>|<label>`.
  Carries protection (`hsm`, `tpm`, `smartcard`, `software`, `unknown`), exportability, and the store's own attributes
  (for Luna: extractable, never-extractable, sensitive, local, plus the private/public object UIDs).
* **Link**: certificate.spkiSha256 = key.spkiSha256. When a source can't give the public key, a collector sends a
  `keyHint` (`<store>|<label>`); a hint never links a certificate whose public key differs from one the key already has.

A Luna key pair is two PKCS#11 objects (`-priv`, `-pub`). c360 shows it as one key with both object UIDs.

## Envelope (collector output), schema `c360.envelope/1`

```json
{ "schema": "c360.envelope/1", "collector": "luna", "host": "HOST01", "collectedAt": "2026-11-09T00:00:00Z",
  "certificates": [ { "der": "<base64>", "location": "...", "status": "Revoked", "keyHint": "luna:my-partition|app-rsa" },
                    { "parsed": { "sha256": "...", "spkiSha256": "...", "notAfter": "...", "dnsNames": [] }, "location": "..." } ],
  "keys": [ { "label": "le-key", "store": "luna:my-partition", "protection": "hsm", "extractable": false,
              "spki": "<base64, optional>", "attributes": {}, "objects": {} } ],
  "errors": [],
  "requests": [ { "sysId": "<32 hex>", "number": "RITM0010001", "serialNumber": "...", "ca": "...", "reasonCode": "...", "link": "..." } ] }
```

`requests` appears only in the `servicenow` envelope (see Revocations); the server keeps only known fields
(`cleanRequest` in `server/model.mjs`), trims them, and drops any link not on `*.service-now.com`.

## New hire

Left navigation → **New hire** (the start page, above Inventory). Written for someone with only a passing knowledge of
PKI and secrets who has just been told "you own certificate management": what needs them today (live counts from the
inventory: failing or late collectors, expired-and-installed, expiring within 30 days, renewals waiting on a person,
open revocation requests, expiring secrets, BAD posture grades, shadow certificates, each with a button to its page),
what the estate holds (providers, installed and shared certificates, key protection, secrets, collectors), the job and
where each part lives, a ten-step first-week plan (ticks kept in the browser), common requests and where to go, the
terms they will hear tied to the page that shows them, and what c360 does not do. Content and the two pure functions
(`today`, `estate`) are in `public/newhire.js`; `tests/newhire.test.mjs` keeps every link pointing at a real page and
the text free of site details.

## About this page

Every page opens with a collapsible "About this page" box (`#guide`, above the tiles): what you are looking at, how
to use it, worked examples and why the page exists, for the same reader as New hire. Open by default; closing it is
remembered per page in the browser (`c360.guide.closed`). Discovery's box also holds "How discovery works here",
built from the live ct and tlsscan settings. Collectors adds a Health column (OK, Late after 26 hours, Problem) and a
collapsible "Adding a new collector" guide (read-only access, credential, which computer, schedule, inbox format,
failure and staleness, duplicates, testing) that the box links to. Content: `public/pageguide.js`;
`tests/pageguide.test.mjs` requires a full guide for every page in the menu and keeps the text free of site details.

## Busy feedback

No button press may look like nothing happened. Buttons that wait on the server (Refresh, Prove, Trust, Remove,
Renew, Cancel renewal, Run test, the issuer tests) go through `withBusy` in `public/busy.js`: the button is disabled,
shows a spinner and its own wording ("Refreshing…", "Checking CRL and OCSP…", "Testing AD CS…"), carries
`aria-busy`, and a failure appears as "Failed: reason" next to it. The context bar's status line (`#activity`) names
the running action, and any server call slower than 300 ms shows "Loading…" there, so a new button is covered before
it gets its own wording. Instant buttons (page links, tiles, sort, filters, Copy) show a pressed state and their result
at once. Reduced motion keeps the wording and stops the spinner. `tests/busy.test.mjs` fails on a POST without
`withBusy`.

## Expiry

Left navigation → **Expiry**. Every certificate from every collector, soonest expiry first, in bands:
Expired, 7 days, 30 days, 60 days, 90 days, Later. Grade: red = expired or within 7 days, amber = within 30, purple =
within 90. Tiles count the expiry **work**: certificates that are not revoked, not renewed by Windows itself
(device certificates), and not **replaced**. Replaced = a newer, non-revoked certificate with the same name from the
same issuer exists (issued later, expires later), so the old one's expiry needs no action. An expired leaf certificate
that no collector finds installed anywhere is **history** (old CA records, old CT entries, lab certificates nobody
deployed) and is not work either; expired and still installed, or an expired CA certificate, always is. **Renewal** says who
renews it: Windows (automatic), ACME (Let's Encrypt; "Posh-ACME" when the file collector sees it in that folder), or
Manual (needs a person, or a change request in a separate change tool). The Manual count is the list to automate before public TLS lifetimes drop
(200 days from March 2026, 100 from March 2027, 47 from March 2029).

Next sources for this page: Entra app registration secrets and certificates (Graph, read-only), SAML/OIDC signing
certificates (federation metadata), and Azure Key Vault certificates (read-only collector on the Docker host).

## Posture

Left navigation → **Posture** (`server/posture.mjs`). One grade per certificate (ok / info / warn / bad, worst
finding wins) for every certificate someone owns (not Windows device certificates, not history rows). Checks: expiry
(from the Expiry page), RSA below 2048 (bad), RSA 2048 on a CA (info), SHA-1 signature (bad), private key in
software or exportable (warn), one certificate installed in several places (warn), a public certificate longer than
the CA/Browser Forum limit in force when it was issued (bad: 398 days, 200 from 2026-03-15, 100 from 2027-03-15, 47
from 2029-03-15), a public certificate renewed by hand (warn: 47-day readiness), and a private leaf longer than 398
days (info). Tiles: graded count, bad, warn, % of public certificates renewed automatically, % of all, % of private
keys in an HSM or TPM, shared, and the RSA/ECC count (the post-quantum migration list; information, not a fault).

## Discovery

Left navigation → **Discovery**.

* **Shadow certificates** (`shadowReasons` in `server/model.mjs`): a live, non-revoked, not-replaced public certificate
  from the CT logs that c360 cannot account for. Flagged when no collector finds it installed and no key collector
  holds its key, or when its issuer is not in `ct.expectedIssuers` (container config; staging issuers are ignored).
  A shadow certificate also gets a "Shadow" warning on the Posture page.
* **TLS sweep** (collector `tlsscan`, `collectors/sources/tlsscan.ps1`, in the container every hour): for each
  `tlsscan.targets` entry (`cidr` up to /22, or `host`, with `ports`) it completes a TLS handshake and records the
  certificate presented. Read-only: a ClientHello only, no request, no login; any certificate is accepted only to read
  it. Each observation carries `target` ("ip:port"); that server, not the scanning PC, becomes the allocation, so a
  certificate served by two servers shows as shared. No targets = empty envelope, no error.

## Secrets (every secret, by name and location)

Left navigation → **Inventory → Secrets** (`#secrets`; the old `#entra` link opens it). One list of every secret c360
can see, with where it lives (computer and vault or folder, Key Vault, or Entra tenant and app), its expiry and last
change where the source records them, and how to rotate it. **Names, locations and dates only: no collector reads a
secret value**, and the server keeps known fields only (`server/secrets.mjs`, `cleanSecret`).

* **Collector `secrets`** (`collectors/sources/secrets.ps1`, host scheduled task "c360 windows collector", hourly, as
  the signed-in user, because a container can't see the user's vaults): every SecretManagement vault registered for
  that user (`Get-SecretVault`, then `Get-SecretInfo` only; `Get-Secret` is never called), and secret files by path and
  dates only (never opened): the Docker secret files from `.env` (`C360_LUNA_PIN_FILE`, `C360_F360_SECRET_FILE`, shown
  as copies of their vault secret), `Chrystoki.conf`/`crystoki.ini` in `C360_LUNA_CLIENT_DIR`, `acct.json`/`*.key`/
  `*.pfx` in `C360_POSH_ACME_DIR`, and every file under `C360_SECRET_FILES` (`;`-separated) or `secrets.files` in the
  collector config. SecretStore keeps no dates, so those rows show "no expiry date" and "not recorded" unless the
  secret's metadata has an expiry/created/rotated key.
* **Collector `keyvault`** (`server/keyvault.mjs`, in the container every hour): for each vault in `C360_KEYVAULTS`,
  `GET /secrets`, `/keys`, `/certificates` (list calls only; never a single-secret GET, so no value is returned), with
  created/updated/expiry dates. Signs in as the same app registration as `entra`; that app needs the Azure role
  **Key Vault Reader** on each vault (RBAC vaults) or an access policy with only List on secrets, keys and certificates.
  A 403 says so on the page. No `C360_KEYVAULTS` = off.
* **Entra app credentials** from the `entra` collector (below) are rows of the same list, with a link to the Entra
  admin center.
* **Not collected yet**: secrets on other computers (each needs its own `secrets` collector and a way to deliver its
  envelope to c360), Windows Credential Manager, GitHub repository secrets, SCIM tokens.

## Entra apps (shared tenant collector)

Shown on **Inventory → Secrets** (the Entra apps page became part of it).

* **Collector `entra`** (`server/entra.mjs`, in the container every hour, first in each run): the Microsoft Entra
  tenant scan is the shared package `@sectechtalk/f360-collector`, the same code f-360 uses. It is a release `.tgz`
  vendored in `vendor/` and installed with `npm install ./vendor/<file>` (package.json: `file:vendor/...`); the
  Dockerfile copies `vendor/` before `npm ci`, so the build needs no token and no registry. Its source is never copied
  into c360 and it is not a sidecar. The command line `f360-collect` is also in the image (`node_modules/.bin`).
* **Sign-in**: app registration with Microsoft Graph *application* permissions `Application.Read.All` and
  `Directory.Read.All` (read-only, admin consent). `F360_TENANT_ID` and `F360_CLIENT_ID` come from `.env`; the client
  secret comes from the host vault (`C360_SECRET_VAULT`, secret `f360-client-secret`), which
  `scripts/Initialize-C360Host.ps1` writes to the Docker secret file `C360_F360_SECRET_FILE` (mounted as
  `/run/secrets/f360_client_secret`, read through `F360_CLIENT_SECRET_FILE`). Never in the image or the repo.
  No `F360_TENANT_ID` = the package's fictional sample tenant, labelled SAMPLE on the page and the Collectors page.
* **Data**: contract v1 `f360.federation-credentials`. The envelope carries `credentials` (with `sample` and
  `tenant`); the server keeps known fields only (`cleanCredential`), links only to `entra.microsoft.com`, upserts by
  `item.id` (newest envelope wins), and recounts status and days left at build time (30-day expiring window). Entra
  credentials stay out of the certificate inventory: client secrets are not certificates, and app/SAML certificates
  come without a body (only the thumbprint).
* **Updating the package**: copy the new `.tgz` from the f360-collector repo's `release/` into `vendor/`, run
  `npm install ./vendor/<new file>`, delete the old `.tgz`, commit, rebuild the image.

## Revocations (ServiceNow-driven, read-only)

Left navigation → **Changes → Revocations**. Screenshot: `docs/images/c360-revocations.png`.

* **Collector `servicenow`** (`collectors/sources/servicenow.ps1`), run by the Docker host's scheduled task
  "c360 windows collector" (`-Source windows,servicenow`), because the login is in the host's SecretManagement vault:
  secret `servicenow`, a PSCredential whose metadata `Url` is `https://<instance>.service-now.com` (the same secret the
  pki-lab ServiceNow scripts use). Vault: `servicenow.secretVault` in the collector config, else `C360_SECRET_VAULT`,
  else `c360`. One GET to the Table API for `sc_req_item` rows of the catalog item "Certificate Revocation"
  (variables `ca`, `serial_number`, `reason_code`, `justification`). It never creates, updates or comments anything.
* **Matching** (`server/revocations.mjs`): by serial number (case, separators and leading zeros ignored), with the CA
  named in the ticket as tie-break. Stages: *Not in inventory* → *Waiting for revocation* → *Revoked at CA* (a CA
  collector reports Revoked) → *Proven*.
* **Blast radius**, shown before the CA acts: computers and places it is installed, shared or not, key protection, and
  other live certificates on the same private key (revoking the certificate does not retire a compromised key).
* **Proof**: for certificates c360 holds in full (DER), "Prove" (`POST /api/revocations/:sysId/prove`) runs the
  read-only certificate test (CRL download + OCSP) and records whether the CRL lists the serial and OCSP answers
  revoked; results persist in `<tests>/revocation-proofs.json`. Certificates c360 has only as parsed fields (no DER,
  so no CRL/OCSP URLs) are proven by the CA record.
* **Evidence**: "Copy evidence" gives text for a person to paste into the ticket. c360 never revokes a certificate and
  never writes to ServiceNow; both stay with the CA operator and the ticket owner.

## Renewals (closed loop, CSR relay)

Left navigation → **Changes → Renewals**; the **Renew** button is in any certificate's detail panel.
Screenshot: `docs/images/c360-renewals.png`. Code: `server/renewals.mjs`, `tools/Request-C360Renewal.ps1`.

1. **Renew** (`POST /api/renewals {certificateId, target, keyStore}`) records a renewal in `data/csr/renewals/<id>.json`
   and returns a one-time 64-hex token, shown once inside the command for the target computer. Only its SHA-256 is kept.
2. On the target, `Request-C360Renewal.ps1 -Server <c360 URL> -Id <id> -Token <token>` (Windows PowerShell 5.1 or 7)
   asks c360 what to request (`GET /api/renewals/:id/request`), runs `certreq -new` with the **Microsoft Platform Crypto
   Provider** (key made in the TPM, not exportable; machine store by default, elevated), and sends the CSR
   (`POST /api/renewals/:id/csr`). c360 checks the CSR's self-signature and that its CN is the renewed certificate's CN.
3. A person submits the CSR to the CA with the command the page shows, run on the Docker host: AD CS via
   `tools/Submit-C360Renewal.ps1`. When the CA runs in a Hyper-V VM on the Docker host (`C360_CA_VM` in `.env`), it copies
   the CSR into that VM over PowerShell Direct (the local Hyper-V channel, not network remoting) and runs certreq there
   with the CA admin login (`C360_CA_ADMIN_USER`, password from vault secret `C360_CA_ADMIN_SECRET`), so nobody types a
   password. Elsewhere (or `-Method RunAs`) it runs
   certreq under `runas /netonly`, so a host outside the CA's domain can submit; the CA name is the AD CS issuer c360
   already knows, the host is `LAB_PKI_IP`; `renewal.adcs { config, user, template }` overrides) or Let's Encrypt (`New-C360LetsEncryptCert.ps1`). The
   result must land as `data/csr/renewals/<id>.cer` (`.prod.cer` / `.staging.cer` from the Let's Encrypt tool); c360
   accepts it only if it carries the CSR's public key. **c360 itself never contacts a CA.**
4. The script polls `GET /api/renewals/:id/certificate` (202 until issued). certreq -accept needs the issuing chain to
   build, so if it doesn't, the script lists the CAs this computer lacks (`GET /api/renewals/:id/chain`: the CA
   certificates above the issued one, from `<id>.chain.pem` that Submit saves from the CA (built on the CA VM, plus any CA certificate files in `C360_CA_FILES_DIR`) and
   from inventory CA certificates that carry DER; the pkilab bridge rows carry none) and stops; re-run with `-TrustLabCA` to add them to the machine's
   Trusted Root / Intermediate stores. It then installs it with `certreq -accept`, and
   reports thumbprint, store and key provider (`POST /api/renewals/:id/installed`; the thumbprint must match).
5. c360 writes `data/inbox/renewal-<TARGET>.json` (collector `renewal`): the new certificate installed on the target
   with its TPM key linked by SPKI. The inventory then shows it on that computer and marks the old one Replaced.

Every target endpoint needs the `X-C360-Token` header, or the headers of a Trusted renewal agent for the target computer.

### Renewal agent and Defender Live Response (nobody at the target computer)

Code: `server/agents.mjs`, `tools/Request-C360Renewal.ps1` (`-Install`, `-Run`, `-Check`, `-Remove`),
`tools/Invoke-C360Defender.ps1`, `tools/Register-C360DefenderApp.ps1`.

* **Agent.** `Request-C360Renewal.ps1 -Install -Server <c360 URL>` (elevated, or through Live Response as SYSTEM)
  copies itself to `C:\ProgramData\c360\agent` (SYSTEM and Administrators only), makes a random 32-byte key there,
  registers it (`POST /api/agents/register`, headers `X-C360-Agent` + `X-C360-Agent-Key`; c360 keeps only the SHA-256 in
  `data/csr/agents/<COMPUTER>.json`) and creates the scheduled task **c360 renewal agent** (SYSTEM, every 10 minutes and
  at startup). The agent is **Pending** and opens nothing until someone presses **Trust** on the Renewals page (dashboard
  only: `POST /api/agents/:computer/trust` with `X-C360-Request`). Reinstalling with a new key puts it back to Pending.
* **Agent pass** (`-Run`): `GET /api/agent/renewals` lists this computer's machine-store renewals still waiting on it; for
  each it does steps 2 to 5 above without waiting (CSR made and sent, or issued certificate installed and reported) and
  logs to `C:\ProgramData\c360\agent\logs`. A trusted agent can use the per-renewal endpoints only for renewals whose
  target is its own computer, and can never create, cancel or submit a renewal. User-store renewals stay manual.
* **Defender Live Response** (primary push): `Invoke-C360Defender.ps1` runs on the Docker host as the person, never in the
  container. It uploads `Request-C360Renewal.ps1` to the Live Response library (`-Publish`, optionally signed), installs
  the agent (`-Install -Computer X`), or runs one pass now (`-RunNow -Computer X`) through
  `POST /api/machines/{id}/runliveresponse` (RunScript), waits for the result and notes it on the renewal
  (`POST /api/renewals/:id/dispatch`, shown as "Last push"). `-Dispatch` (optionally every 5 minutes with `-Schedule`)
  does this for every renewal waiting on a computer. App permissions: WindowsDefenderATP `Machine.Read.All`,
  `Machine.LiveResponse`, `Library.Manage` (app made by `Register-C360DefenderApp.ps1`, secret `c360-defender-secret` in
  the host vault). Needs Defender for Endpoint Plan 2 or Defender for Business (signed scripts only), Live Response
  turned on, and the device online (requests wait up to 2 hours; RunScript times out after 10 minutes).
* Submitting the CSR to the CA stays a person's step (`Submit-C360Renewal.ps1`): it issues a real certificate. Config (container config): `"renewal": { "serverUrl":
"http://<docker host LAN IP>:3360", "adcs": { "config": "<CA host>\\<CA name>", "template": "<template>" } }`.
  The other `renewal` keys only change the commands the pages show: `agentScript` (where target computers find
  `Request-C360Renewal.ps1`, for example a share every computer sees; default `.\Request-C360Renewal.ps1`), `hostRepo`
  (the c360 folder on the Docker host; default the current folder) and `scriptsDir` (an optional folder of the site's
  own setup scripts, used in the Secrets page rotation steps).

## Change requests

Certificate change requests (new certificates, approvals, signed delivery) live in **r360** (Remediation 360); c360's
Renewals page covers renewing a certificate it already knows. r360 delivers a signed enrollment
script to the target computer; the computer creates its private key locally (TPM) and requests the
certificate from the provider named in the request. c360 stays the inventory and shows the result.

## Tests (synthetic transactions, read-only)

Left navigation → **Tests**.

* **Certificate test**: pick any certificate c360 has full DER for (luna, ct, file, windows collectors) and a script:
  everything / CRL / AIA / OCSP / Windows. The container downloads each CRL (and delta CRL), checks next-update
  freshness, the CRL signature against the issuer key and whether the serial is listed; downloads the AIA issuer
  certificate and builds the chain; sends a real OCSP request. The page shows the certificate's properties and
  PowerShell commands built for that certificate (certutil -verify -urlfetch, X509Chain, trust-store lookup by
  thumbprint, CRL download, CAPI2 log).
* **Windows script**: the container drops a request in `data/tests/requests`; the scheduled task
  `c360 host tests` on the Docker host (`tools/Invoke-C360HostTests.ps1`, every 2 minutes, no console window, as the signed-in user) runs
  certutil -verify -urlfetch, a machine-context X509Chain with online revocation, and looks up each chain
  certificate in LocalMachine Root / AuthRoot / CA / Disallowed, then writes `data/tests/results/<id>.json`.
  Two folders, no listener, no remoting. Other PCs get the same runner when they get collectors.
* **Issuer tests**: Test AD CS (validates current AD CS-issued certificates end to end; AD CS has no anonymous API,
  and certutil -ping needs a domain-joined PC), Test OpenBao (`/v1/sys/health`, `/v1/<mount>/ca`, `/v1/<mount>/crl`,
  ACME directory; URL in `tests.openbao` of the collector config), Test Let's Encrypt (ACME directories, ARI renewal
  window per certificate, CRL and chain).
* Nothing requests, renews, revokes or installs a certificate. Issuance tests (a throwaway certificate from each CA)
  would change lab CAs and need the CA owner's OK first.

## Roadmap

1. **Now:** collectors + local dashboard on one Docker host, inbox folder.
2. Native collectors for AD CS and Azure Key Vault (read-only identity), so the lab bridge is optional.
3. Orphan TPM keys (no certificate) via the Platform Crypto Provider; Luna public-key export so HSM keys link by SPKI
   without hints.
4. Other computers post envelopes over HTTPS to the server; Entra sign-in with app roles before anything
   listens beyond localhost.
5. Expiry alerts into ServiceNow.
6. Public export with a scrub gate (`tools/Export-C360Public.ps1`).

## Commercial CAs: DigiCert and Sectigo

Both collectors run in Node in the container with every collection, and both are **off** (no envelope, no row on the
Collectors page) until their secret is in the host vault. They were built from the vendors' published API
documentation and tested only against sample responses shaped like that documentation
(`tests/fixtures/vendorca/`); the Collectors page labels each row "Not tested against a live account" until that
changes. Read-only: GET requests only (plus Sectigo's OAuth token request). No ordering, reissue, renewal or
revocation. Certificates are downloaded as PEM so they merge with every other sighting by SHA-256 and link to keys.
Provider names are DigiCert and Sectigo; both are issuing providers (Issued, Expiry), not installation places.

* **Collector `digicert`** (`server/digicert.mjs`). Docs: dev.digicert.com, CertCentral APIs > Services API.
  * `GET {base}/order/certificate?filters[status]=issued|revoked&offset&limit=1000` (Orders > List orders;
    `issued` includes expired orders; limit max 5000; `page.total`).
  * `GET {base}/certificate/{certificate_id}/download/format/pem_nointermediate` (Certificates > Download certificate
    by format; glossary "Certificate formats": end-entity certificate only, PEM).
  * Fallback when a download fails: `GET {base}/order/certificate/{order_id}` (Orders > Order info) for the SHA-1
    thumbprint, serial number and dates.
  * Base URL `https://www.digicert.com/services/v2` (US) or `https://certcentral.digicert.eu/services/v2` (EU,
    `C360_DIGICERT_REGION=eu`). Auth header `X-DC-DEVKEY` (Authentication). Rate limits 1000 requests per 3 minutes
    and 100 per 5 seconds, HTTP 429 (Rate limits): the collector paces requests and waits once on a 429.
  * Secret: vault secret `digicert-api-key` → Docker secret `digicert_api_key`. Use a key whose role can only view orders.
* **Collector `sectigo`** (`server/sectigo.mjs`). Docs: scm.devx.sectigo.com.
  * Sign-in, either OAuth 2.0 client credentials at
    `https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token` with base
    `https://admin.{instance}.sectigo.com` (`C360_SECTIGO_INSTANCE`, `C360_SECTIGO_CLIENT_ID`; Authentication,
    Create access token, Base URL explanation), or header login `login`/`password`/`customerUri` with base
    `https://cert-manager.com` (`C360_SECTIGO_LOGIN`, `C360_SECTIGO_CUSTOMER_URI`).
  * `GET {base}/api/ssl/v3?filter=status%3DIssued|Revoked|Expired&page&size=200` (List SSL Certificates; filter syntax
    from Filtering and sorting; status names from the v2 list's enum). Sectigo publishes no response schema and no
    total count for this call: the collector takes each item's `sslId` and pages until a short page.
  * `GET {base}/api/ssl/v2/collect/{sslId}?format=x509CO` (Collect SSL certificate; `x509CO` = certificate only, PEM).
  * Rate limit per instance and IP per minute, HTTP 429 `{code: -53, description}` (Rate limiting): the collector
    waits one minute once.
  * Secret: vault secret `sectigo-secret` (the OAuth client secret or the API admin's password) → Docker secret
    `sectigo_secret`. Use an SCM API admin limited to viewing certificates.
* What to check on the first live run: the counts against the vendor console; that the Sectigo list items carry
  `sslId`; that `x509CO` returns PEM text with `Accept: application/octet-stream`.
