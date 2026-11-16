// Tests > Troubleshooting: the top 10 PKI certificate troubleshooting steps, each tied to the c360 test that automates
// it (Certificate test scripts, the Windows host runner, Issuer tests) and to what to do when that test's check fails.
// Data only; app.js renders it. Classic script: the browser gets window.C360_TROUBLESHOOTING, Node tests get module.exports.
// Rule: every check name that server/tests.mjs or tools/Invoke-C360HostTests.ps1 can report must match a `check` entry
// here (tests/troubleshooting.test.mjs enforces it), so every failed test has a known next step.
(function (root) {
  // run: { tab: 'certtest', script } opens Certificate test with that script picked; { tab: 'issuertest', issuer } runs that issuer test.
  const STEPS = [
    {
      id: 'validity', title: 'Is the certificate inside its validity period, and is the clock right?',
      why: 'Expired certificates cause most PKI outages. "Not valid yet" almost always means the client or the CA has the wrong time.',
      run: [{ tab: 'certtest', script: 'full', label: 'Certificate test: Everything' }, { tab: 'expiry', label: 'Inventory > Expiry' }],
      checks: [
        { check: 'Validity period', result: 'FAIL: expired N days ago', fix: 'Replace it now. AD CS certificate: open it in Inventory and press Renew (Changes > Renewals runs the CSR relay to the computer that holds the key). Let\'s Encrypt: renew through ACME (command under Test Let\'s Encrypt below). Then update every place listed under "Installed" on the Issued page.' },
        { check: 'Validity period', result: 'FAIL: not valid yet', fix: 'Check the clock on the client and on the CA with the w32tm commands below. A clock more than a few minutes off breaks TLS and Kerberos; fix time sync (domain members sync from the domain controller, the DC from an outside source).' },
        { check: 'Validity period', result: 'WARN: under 30 days left', fix: 'Plan the renewal this week. Public certificates are capped at 200 days today and 47 days from 2029, so anything renewed by hand belongs on the Posture page list.' }
      ],
      commands: [
        { label: 'Time on this computer and its time source', cmd: 'w32tm /query /status\nw32tm /stripchart /computer:time.windows.com /samples:3 /dataonly' },
        { label: 'Every machine certificate on this computer, soonest expiry first', cmd: 'Get-ChildItem Cert:\\LocalMachine\\My | Sort-Object NotAfter | Format-Table NotAfter, Subject, Thumbprint, HasPrivateKey' }
      ]
    },
    {
      id: 'name', title: 'Does the name the client uses appear in the Subject Alternative Name?',
      why: 'Browsers and most TLS clients ignore the Common Name and check only the SAN. A missing name, or an IP address used where only a DNS name is listed, gives a name-mismatch error even when everything else is valid.',
      run: [{ tab: 'certtest', script: 'full', label: 'Certificate test: read "Subject alternative names"' }],
      checks: [],
      gap: 'No automated check yet. The Certificate test shows the SAN list under Certificate properties, and for certificates with DNS names its PowerShell list includes Test-Certificate -DNSName; compare by eye against the name in the client\'s URL.',
      commands: [
        { label: 'What name does the server actually present for this hostname? (replace the hostname)', cmd: '$h = \'server.example.com\'\n$t = [Net.Sockets.TcpClient]::new($h, 443); $s = [Net.Security.SslStream]::new($t.GetStream(), $false, { $true })\n$s.AuthenticateAsClient($h); $c = [Security.Cryptography.X509Certificates.X509Certificate2]$s.RemoteCertificate\n$c.Extensions | Where-Object { $_.Oid.Value -eq \'2.5.29.17\' } | ForEach-Object { $_.Format($true) }; $t.Dispose()' }
      ],
      fix: 'If the name is missing, reissue with the right SAN list (renewing copies the old names; a new request is needed to change them).'
    },
    {
      id: 'chain', title: 'Can the chain be built up to a root (AIA and intermediates)?',
      why: 'A client must find every intermediate between the certificate and a root it trusts. It gets them from the server\'s TLS handshake, its own store, or by downloading them from the AIA "CA Issuers" URL in the certificate.',
      run: [{ tab: 'certtest', script: 'aia', label: 'Certificate test: AIA script' }],
      checks: [
        { check: 'AIA', result: 'FAIL: ENOTFOUND / no answer / HTTP 404', fix: 'The AIA URL in the certificate cannot be reached from the container. ENOTFOUND: the host name does not resolve in Docker (lab names such as the pkilab PKI host need their IP in .env, PKILAB_PKI_IP). Timeout: the web server behind the URL is down or firewalled. HTTP 404: the issuing CA certificate was never copied to that web folder; on the CA, copy the .crt from C:\\Windows\\System32\\CertSrv\\CertEnroll to the folder behind the URL.' },
        { check: 'AIA', result: 'FAIL: downloaded certificate did not sign this certificate', fix: 'The AIA location holds the wrong CA certificate, usually the old one after a CA renewal with a new key. Publish the current CA certificate (same file name the URL uses) and keep the old one available under its own name until everything it issued has expired.' },
        { check: 'AIA', result: 'WARN: could not read a certificate (PKCS#7)', fix: 'Valid: the URL serves a .p7c bundle, which c360 does not parse. Run the Windows script (step 10) to confirm Windows can use it.' },
        { check: 'Chain', result: 'WARN: incomplete, issuer not found in the inventory or by AIA', fix: 'c360 found no issuer by inventory or AIA. Add the issuing CA certificate to a collector (file collector path) or fix AIA as above. On a server, also make sure it sends its intermediate certificate in the handshake (installed in LocalMachine\\CA, or in the PEM bundle for Linux and appliances).' }
      ],
      commands: [
        { label: 'Interactive URL check: shows each AIA, CDP and OCSP fetch and its result', cmd: 'certutil -URL "$HOME\\Downloads\\certificate.pem"' }
      ]
    },
    {
      id: 'trust', title: 'Does the client trust the root (and has anything been distrusted)?',
      why: 'A complete chain still fails if the root is not in the client\'s Trusted Root store, or if any certificate in the chain sits in Untrusted (Disallowed).',
      run: [{ tab: 'certtest', script: 'windows', label: 'Certificate test: Windows script' }],
      checks: [
        { check: 'Root in stores', result: 'FAIL: NOT in Root or AuthRoot', fix: 'This computer does not trust the root. Lab root: deploy it to every client (Intune trusted certificate profile, Group Policy > Public Key Policies > Trusted Root Certification Authorities, or on one PC: Request-C360Renewal.ps1 -TrustLabCA). Public roots: run Windows Update (AuthRoot updates).' },
        { check: 'Root in stores', result: 'FAIL: DISALLOWED', fix: 'Someone or Microsoft explicitly distrusted it. Find out why before removing it from LocalMachine\\Disallowed; a distrusted public CA means the certificate must be replaced with one from another CA.' },
        { check: 'Intermediate in stores', result: 'INFO: not in any store', fix: 'Fine while AIA stays reachable. If AIA is down (step 3), install the intermediate in LocalMachine\\CA on the server so it is sent in the handshake.' },
        { check: 'Root', result: 'FAIL: Windows could not reach a root', fix: 'Windows built no path to any root: fix AIA (step 3) first, then trust (this step).' }
      ],
      commands: [
        { label: 'Is a given thumbprint trusted, present or distrusted on this computer?', cmd: '$t = \'PASTE-THUMBPRINT\'\nGet-ChildItem Cert:\\LocalMachine\\Root, Cert:\\LocalMachine\\AuthRoot, Cert:\\LocalMachine\\CA, Cert:\\LocalMachine\\Disallowed |\n  Where-Object Thumbprint -eq $t | Format-Table PSParentPath, Subject, NotAfter' }
      ]
    },
    {
      id: 'ca', title: 'Are the CA certificates themselves still valid?',
      why: 'A CA certificate that expires takes every certificate under it down at once, and nothing a CA issues can outlive it. Renew CAs long before they expire.',
      run: [{ tab: 'certtest', script: 'aia', label: 'Certificate test: AIA script' }, { tab: 'issuertest', issuer: 'openbao', label: 'Issuer test: OpenBao' }],
      checks: [
        { check: 'CA certificate', result: 'FAIL: expired', fix: 'Every certificate under this CA is now untrusted. Renew the CA certificate (AD CS: Certification Authority console > All Tasks > Renew CA Certificate; offline root: start its VM for this), publish it to AIA and to clients, then reissue the end-entity certificates.' },
        { check: 'CA certificate', result: 'WARN: under 180 days', fix: 'Schedule the CA renewal now: a CA should be renewed when it reaches half its life, and an issuing CA can only issue certificates that end before it does.' }
      ],
      commands: [
        { label: 'On the CA: its own certificate(s) and dates', cmd: 'certutil -ca.cert "$env:TEMP\\ca.cer"; certutil -dump "$env:TEMP\\ca.cer" | Select-String \'NotAfter|Subject:\'' }
      ]
    },
    {
      id: 'crl', title: 'Can every CRL be downloaded, is it current, and is it signed by the CA?',
      why: 'Windows and most clients fail closed when revocation cannot be checked: an expired or unreachable CRL breaks every certificate that points to it, even valid ones. Offline roots are the classic case: their CRL must be re-signed by hand before it expires.',
      run: [{ tab: 'certtest', script: 'crl', label: 'Certificate test: CRL script' }],
      checks: [
        { check: 'CRL', result: 'FAIL: ENOTFOUND / timeout / HTTP error', fix: 'The CDP URL is unreachable. Same causes as AIA in step 3 (name resolution, web server down, file missing). The URL the check names is exactly where the CRL file must be.' },
        { check: 'CRL', result: 'FAIL: EXPIRED (next update passed)', fix: 'Publish a new CRL now. Issuing CA (AD CS): on the CA run certutil -crl, then confirm the file reached the CDP web folder. Offline root: start the root VM, run certutil -crl, copy the .crl from C:\\Windows\\System32\\CertSrv\\CertEnroll to the CDP web folder, shut the VM down. Then lengthen the publication period or put the re-signing on a calendar.' },
        { check: 'CRL', result: 'WARN: in the last 20% of its validity', fix: 'The CA should have published a new CRL by now. Check the CA service is running and that publishing to the CDP location works; publish by hand with certutil -crl.' },
        { check: 'CRL', result: 'FAIL: SIGNATURE DOES NOT MATCH THE ISSUER', fix: 'The CRL was signed by a different key than the certificate\'s issuer, usually a CA renewed with a new key whose CRL replaced the old one at the same URL. Each CA key needs its own CRL file (AD CS adds a (1), (2) suffix); restore the right file at this URL.' },
        { check: 'CRL', result: 'FAIL: THIS CERTIFICATE IS REVOKED', fix: 'Go to step 8.' },
        { check: 'CRL', result: 'FAIL: not a DER CRL', fix: 'The URL returns something else (an HTML error page, a login page, a proxy block). Open the URL in a browser from the same network.' },
        { check: 'CRL', result: 'INFO: LDAP URL not fetched from the container', fix: 'ldap:// CDPs only work for domain-joined Windows clients. Run the Windows script (step 10) to test them; for anything not domain-joined, the CA must also publish an http:// CDP.' },
        { check: 'Delta CRL', result: 'FAIL / WARN', fix: 'Same as the base CRL above. Delta CRLs expire fast (often daily), so a stopped CA service shows here first.' },
        { check: 'CRL distribution points', result: 'WARN: this certificate names no CRL', fix: 'Revocation can only be checked by OCSP. If there is no OCSP URL either (step 7), clients cannot check revocation at all: add a CDP to the CA\'s extensions and reissue.' }
      ],
      commands: [
        { label: 'On an AD CS CA (admin): publish a new CRL and show where it goes', cmd: 'certutil -crl\ncertutil -getreg CA\\CRLPublicationURLs' },
        { label: 'On any PC: download a CRL and read its dates (replace the URL)', cmd: 'Invoke-WebRequest \'http://pki.example.com/ca.crl\' -OutFile "$env:TEMP\\c360.crl"; certutil -dump "$env:TEMP\\c360.crl" | Select-String \'ThisUpdate|NextUpdate\'' }
      ]
    },
    {
      id: 'ocsp', title: 'Does the OCSP responder answer, and with GOOD?',
      why: 'OCSP gives a live status for one certificate. Responders fail quietly: a responder that answers "unauthorized" or "unknown" is as bad as one that is down.',
      run: [{ tab: 'certtest', script: 'ocsp', label: 'Certificate test: OCSP script' }],
      checks: [
        { check: 'OCSP', result: 'FAIL: HTTP error / no answer', fix: 'The responder is down or unreachable. AD CS Online Responder: check the OCSP service and IIS on the responder server.' },
        { check: 'OCSP', result: 'FAIL: responder answered "unauthorized"', fix: 'The responder has no revocation configuration for this CA (or for this CA key after a renewal). Add or update the revocation configuration in the Online Responder console.' },
        { check: 'OCSP', result: 'FAIL: status UNKNOWN', fix: 'The responder serves this CA but does not know this serial: its CRL source is stale or it is pointed at the wrong CA key. Refresh the revocation configuration.' },
        { check: 'OCSP', result: 'FAIL: status REVOKED', fix: 'Go to step 8.' },
        { check: 'OCSP', result: 'WARN: issuer certificate not found', fix: 'An OCSP request needs the issuer\'s key hash. Fix the chain first (step 3).' },
        { check: 'OCSP', result: 'INFO: no OCSP URL (Let\'s Encrypt)', fix: 'Expected: Let\'s Encrypt stopped OCSP in 2025 and uses CRLs only. Nothing to do.' }
      ],
      commands: [
        { label: 'On the responder: OCSP signing certificate dates (it expires every few weeks and must auto-renew)', cmd: 'Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains \'1.3.6.1.5.5.7.3.9\' } | Format-Table NotAfter, Subject' }
      ]
    },
    {
      id: 'revoked', title: 'Has the certificate been revoked, and was that intended?',
      why: 'A revoked certificate fails everywhere revocation is checked. Sometimes it was the plan (a ServiceNow revocation request), sometimes the wrong serial was revoked.',
      run: [{ tab: 'certtest', script: 'full', label: 'Certificate test: Everything' }, { tab: 'revocations', label: 'Changes > Revocations' }],
      checks: [
        { check: 'CRL', result: 'FAIL: THIS CERTIFICATE IS REVOKED (since date)', fix: 'The CA has revoked it. Follow the paragraph below.' },
        { check: 'OCSP', result: 'FAIL: status REVOKED', fix: 'Same: the responder confirms the revocation. Follow the paragraph below.' }
      ],
      fix: 'Check Changes > Revocations for the ServiceNow request that asked for it. Intended: replace the certificate everywhere it is installed (Issued page, "Installed"). Not intended: a revocation cannot be undone (except reason "certificate hold" on AD CS: certutil -revoke <serial> unrevoke), so issue a new certificate and install it.',
      commands: [
        { label: 'On an AD CS CA: is this serial revoked, when and why?', cmd: 'certutil -view -restrict "SerialNumber=PASTE-SERIAL" -out "SerialNumber,RequestDisposition,RevokedWhen,RevokedReason,CommonName"' }
      ]
    },
    {
      id: 'binding', title: 'Is the right certificate installed, with its private key, where the service uses it?',
      why: 'A renewed certificate does nothing until the service is switched to it. Other common causes: the certificate was imported without its private key, the service account cannot read the key, or two servers share one certificate and only one was updated.',
      run: [{ tab: 'discovery', label: 'Inventory > Discovery (what each server presents)' }, { tab: 'allocations', label: 'Inventory > Allocations' }, { tab: 'hsm', label: 'Inventory > HSM' }],
      checks: [],
      gap: 'Partly automated. The Discovery TLS sweep shows the certificate each server presents (an old certificate still served after a renewal shows up there), Allocations lists every place a certificate is installed and flags shared ones, and the HSM page shows which keys c360 can see. No test checks yet that the private key is present and readable by the service account.',
      commands: [
        { label: 'On the server: machine certificates and whether each has its private key', cmd: 'Get-ChildItem Cert:\\LocalMachine\\My | Format-Table Subject, NotAfter, HasPrivateKey, Thumbprint' },
        { label: 'Re-link a certificate to its private key (when HasPrivateKey is False but the key is on this machine)', cmd: 'certutil -repairstore my PASTE-THUMBPRINT' },
        { label: 'Which certificate HTTP.sys / IIS serves on each IP and port', cmd: 'netsh http show sslcert' }
      ]
    },
    {
      id: 'windows', title: 'What does Windows itself say? (certutil -verify -urlfetch, .NET chain, CAPI2 log)',
      why: 'The container checks the network side; Windows applies its own stores, caches and policies. When the container says PASS and an app still fails, this is where the difference shows.',
      run: [{ tab: 'certtest', script: 'windows', label: 'Certificate test: Windows script' }],
      checks: [
        { check: 'certutil -verify -urlfetch', result: 'FAIL or WARN', fix: 'Read the error codes in the detail (and the full output under it): CERT_E_EXPIRED 0x800B0101 = step 1; CERT_E_CN_NO_MATCH 0x800B010F = step 2; CERT_E_CHAINING 0x800B010A = step 3; CERT_E_UNTRUSTEDROOT 0x800B0109 = step 4; CRYPT_E_REVOCATION_OFFLINE 0x80092013 or CRYPT_E_NO_REVOCATION_CHECK 0x80092012 = steps 6 and 7; CRYPT_E_REVOKED 0x80092010 = step 8.' },
        { check: 'Chain (.NET, machine context, online revocation)', result: 'FAIL', fix: 'The status list in the detail names the problem: NotTimeValid = step 1, PartialChain = step 3, UntrustedRoot = step 4, RevocationStatusUnknown or OfflineRevocation = steps 6 and 7, Revoked = step 8.' },
        { check: 'Windows checks', result: 'INFO: queued, never finishes', fix: 'The host runner (scheduled task "c360 host tests" on the Docker host) is not running. Check it with the first command below; re-register it by running the c360 update script with -Apply on the Docker host.' },
        { check: 'Host runner', result: 'FAIL: (error message)', fix: 'The runner itself failed, usually a certificate it could not read. Send the error line; run the same certificate by hand with the certutil command on the Certificate test page.' }
      ],
      commands: [
        { label: 'On the Docker host: did the host runner run, and how did it end?', cmd: 'Get-ScheduledTaskInfo "c360 host tests" | Format-List LastRunTime, LastTaskResult, NextRunTime' },
        { label: 'CAPI2 log: Windows\' record of chain building and revocation fetches (enable once as admin, reproduce, read)', cmd: 'wevtutil sl Microsoft-Windows-CAPI2/Operational /e:true\nGet-WinEvent -LogName Microsoft-Windows-CAPI2/Operational -MaxEvents 50 | Where-Object Id -in 11, 30, 41, 53, 90 | Format-Table TimeCreated, Id, Message -Wrap' },
        { label: 'Clear the Windows URL cache (stale CRLs and AIA downloads), then test again', cmd: 'certutil -urlcache * delete' }
      ]
    }
  ];

  // Issuer tests (Tests > Issuer tests): every check each one can report, with what to do when it fails.
  const ISSUERS = [
    {
      issuer: 'adcs', title: 'Test AD CS',
      checks: [
        { check: 'AD CS certificates in the inventory', result: 'WARN: 0 CA(s)', fix: 'c360 holds no AD CS-issued certificates, so there is nothing to validate. Check the pkilab and windows collectors on Inventory > Collectors for errors.' },
        { check: 'Probe certificate', result: 'WARN: no current AD CS-issued certificate with DER', fix: 'All AD CS certificates c360 holds are expired, CA certificates, or have no full DER. Add a current one through the file collector, or set tests.adcs.caNames in the container config.' },
        { check: 'Configured URL', result: 'FAIL', fix: 'A URL listed in tests.adcs.urls (CDP or AIA) is unreachable: same causes as steps 3 and 6.' },
        { check: 'Validate', result: 'FAIL / WARN', fix: 'Open "Show checks": the inner check is a step on this page (Validity = 1, AIA and Chain = 3, CA certificate = 5, CRL = 6, OCSP = 7, REVOKED = 8).' },
        { check: 'CA service (DCOM)', result: 'INFO', fix: 'Not tested from the container (needs a domain-joined PC). To check the CA service answers requests, run on a domain member or the CA: certutil -config - -ping' }
      ]
    },
    {
      issuer: 'openbao', title: 'Test OpenBao',
      checks: [
        { check: 'Health', result: 'FAIL: HTTP 503 SEALED', fix: 'OpenBao seals itself on every restart. Unseal it on the Docker host with the key from the SecretStore (command below; the key is never printed).' },
        { check: 'Health', result: 'FAIL: ECONNREFUSED / no answer', fix: 'The OpenBao container is stopped (the pki-lab containers have no restart policy, so a reboot stops them). Start it: docker start pkilab-openbao, then unseal.' },
        { check: 'Health', result: 'FAIL: HTTP 501 NOT initialized', fix: 'This OpenBao has no data: the wrong instance is on the port, or its storage was lost. Do not initialize it again before checking the volume.' },
        { check: 'Health', result: 'WARN: standby', fix: 'Not the active node. Point tests.openbao.url at the active node.' },
        { check: 'CA certificate', result: 'FAIL / WARN', fix: 'The PKI mount\'s CA expired or expires within 180 days: make a new CA in the mount (bao write pki/root/rotate/internal common_name=..., then make it the default issuer) and give clients and cert-manager the new CA certificate.' },
        { check: 'CRL', result: 'FAIL: EXPIRED', fix: 'OpenBao only rebuilds its CRL on demand unless auto_rebuild is on. Rotate it now and turn auto-rebuild on (commands below, with a token allowed to manage pki).' },
        { check: 'ACME directory', result: 'INFO: not enabled', fix: 'Expected in the lab: cert-manager uses the token API. Only enable ACME if a client needs it.' },
        { check: 'OpenBao certificates in the inventory', result: 'INFO', fix: 'Information only. Most are short-lived cert-manager certificates that expire by design.' }
      ],
      commands: [
        { label: 'On the Docker host, PowerShell 7 as the vault owner: unseal OpenBao (key read from the SecretStore, never shown)', cmd: '$k = Get-Secret -Vault pkilab -Name openbao-unseal-key -AsPlainText\nInvoke-RestMethod -Method Put http://127.0.0.1:8200/v1/sys/unseal -Body (@{ key = $k } | ConvertTo-Json) | Select-Object sealed\nRemove-Variable k' },
        { label: 'OpenBao CLI (after bao login): rebuild the CRL now and keep it rebuilt', cmd: 'bao read pki/crl/rotate\nbao write pki/config/crl auto_rebuild=true' }
      ]
    },
    {
      issuer: 'letsencrypt', title: "Test Let's Encrypt",
      checks: [
        { check: 'ACME', result: 'FAIL: directory not reachable', fix: 'The container cannot reach Let\'s Encrypt (internet or DNS from Docker), or Let\'s Encrypt is down: check https://letsencrypt.status.io. Renewals wait until this passes.' },
        { check: "Let's Encrypt certificates", result: 'WARN: none with DER', fix: 'c360 holds no current Let\'s Encrypt certificate with full DER. Check the ct and file collectors on Inventory > Collectors.' },
        { check: 'Renewal window (ARI)', result: 'WARN: RENEW NOW', fix: 'Let\'s Encrypt asks you to renew now (normal at about two thirds of the lifetime, or early after an incident). Renew from the Docker host with the c360 Let\'s Encrypt script (command below; it reuses the CSR, so the key stays in the HSM or TPM).' },
        { check: 'Renewal window (ARI)', result: 'FAIL: no window', fix: 'The ARI endpoint gave no answer for this certificate. Run the test again later; if it persists, renew by date (Expiry page).' },
        { check: 'Validate', result: 'FAIL / WARN', fix: 'Open "Show checks" and follow the step for the inner check. "No OCSP URL" is expected for Let\'s Encrypt.' }
      ],
      commands: [
        { label: "On the Docker host: renew a Let's Encrypt certificate from its CSR (DNS-01, prints the TXT record to create)", cmd: 'docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/NAME.csr -Production' }
      ]
    }
  ];

  const GAPS = [
    'Name match (step 2): shown, not checked.',
    'Intermediates sent by the server: the TLS sweep records only the server certificate, so a server that forgets its intermediate is not flagged.',
    'Private key present and readable by the service account (step 9).',
    'AD CS CA service answering requests (certutil -ping): needs a domain-joined PC.',
    'EJBCA, Azure Key Vault certificates and the Luna HSM have no issuer test yet; their certificates can still be run through Certificate test.'
  ];

  const data = { STEPS, ISSUERS, GAPS };
  if (typeof module === 'object' && module.exports) module.exports = data;
  else root.C360_TROUBLESHOOTING = data;
})(typeof window === 'undefined' ? globalThis : window);
