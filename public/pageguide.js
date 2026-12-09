// "About this page": the explanation at the top of every c360 page. What you are looking at, how to use it, worked
// examples and why the page exists, written for someone with a passing knowledge of PKI and secrets who has just been
// told "you own certificate management" (the same reader as the New hire page). Also the Collectors page intro and its
// "Adding a new collector" guide. Data only; app.js renders it.
// Classic script: the browser gets window.C360_PAGEGUIDE, Node tests get module.exports.
// Write it generically: this file ships in the public repo, so no host names, people, paths, domains or addresses.
// Examples use the fictional contoso.example names the tests use. Live values (the Docker host's name, this site's
// discovery settings) are filled in by app.js at run time from the server, never written here.
(function (root) {
  // Every page: { what, use: [steps], examples: [text], why }. app.js adds live detail under some pages (Discovery
  // settings, the computers that run collectors here).
  const PAGES = {
    start: {
      what: 'The first page in the menu: what Certificates 360 is in two sentences, a first hour in six steps (each opens its page), and what every section of the menu is for. Nothing on it is live data, so it reads the same on the first day as on the hundredth.',
      use: [
        'On your first day, read the welcome, then work down "Your first hour" in order. Each step title opens the page it talks about.',
        'When you cannot remember where something lives, "What each menu section is for" lists the sections top to bottom.'
      ],
      examples: [
        'A colleague asks "is the web server certificate about to expire?": the first hour points you at Expiry, and the menu table tells you Issued holds every certificate if you need its history.'
      ],
      why: 'Every 360 app starts with the same New hire section (Start here, Project setup, Feature requests), so someone who learned one app knows where to begin in the next.'
    },
    setup: {
      what: 'How Certificates 360 runs: the Docker container on port 3360, the one command that updates and restarts it after a merge, the fictional-data demo, and what sign-in, https, the Luna partition and the collectors each need.',
      use: [
        'After a pull request is merged, run the update command in the table in PowerShell 7 in the c360 folder, then check the container shows healthy.',
        'Before you change sign-in or add a computer, read "What each part needs" for the permissions and tools that part expects.'
      ],
      examples: [
        'The page asks you to sign in from another computer but Entra refuses: the table says sign-in beyond the Docker host needs https and a certificate in local/tls.'
      ],
      why: 'Setup steps are easy to forget between changes. Keeping them on a page inside the app means nobody has to remember them or dig through the README.'
    },
    newhire: {
      what: 'The start page for a new certificate owner: what needs you today (live counts from the inventory), what you are responsible for, a first-week plan, the requests people will bring you, the words you will hear, and what c360 does not do.',
      use: [
        'Open it first every morning. "What needs you today" lists problems most urgent first; each button opens the page with the detail.',
        'In your first week, work down "Your first week" in order and tick each step. Ticks are kept in this browser only.',
        'When someone asks you for something, find their question under "When someone comes to you" and follow the links.'
      ],
      examples: [
        '"Collectors failing or late: 1" at the top means one source stopped reporting. Its certificates are missing from every other page until it is fixed, so open Collectors before you trust any other count.',
        '"Expiring within 30 days: 3, 1 of them within 7 days" opens Expiry already filtered to the 7-day band, so you start with the certificate that breaks first.'
      ],
      why: 'Certificate management is a job of many small, scheduled checks. This page turns them into one list so nothing is forgotten, and gives someone new a map of the rest of c360.'
    },

    feedback: {
      what: 'Where to ask for a new Certificates 360 feature or report a bug. The button opens the shared ticket form of the change-request service the 360 apps use, with Certificates 360 already chosen, and the ticket becomes a numbered change request filed with your own sign-in.',
      use: [
        'Choose Open the ticket form. It opens in a new tab.',
        'Pick Feature request or Bug report, give it a short title and the details, and choose File ticket. You get the change number straight away.'
      ],
      examples: [
        'Feature request "Export the Expiry list to CSV", details "A Download button above the table, with every column shown." It is filed with a change number you can follow.'
      ],
      why: 'One place for every request about every 360 app means nothing is lost in email, and each request shows who asked and what happened to it.'
    },

    expiry: {
      what: 'Every certificate c360 has seen, from every collector, sorted soonest expiry first. The tiles count the renewal work by band: expired, within 7, 30, 60 and 90 days, and later. Red means expired or within 7 days, amber within 30 days, purple within 90 days.',
      use: [
        'Click a tile to show only that band; click it again to show everything.',
        'Open a row to see where the certificate is installed ("Installed at"), who issued it and whether it renews itself.',
        'Read the Renewal column. "ACME" and "Windows" renew on their own: confirm they did. "Manual" needs a person: start a renewal with Renew in the details panel, or request one from the CA.',
        'Tick "Show history" to see what is hidden by default: revoked certificates, certificates a newer one already replaces, and expired certificates installed nowhere (old records; nothing depends on them).'
      ],
      examples: [
        'www.contoso.example, Manual, expires in 6 days, installed on WEB01 and WEB02: renew it today and install the new certificate on both servers, then check that the old row moves to "Replaced".',
        'A certificate expired 40 days ago and "Installed on" says "not found": it is history and hidden. Only expired certificates that are still installed, and expired CA certificates, stay in the red band.'
      ],
      why: 'Expiry causes most certificate outages, and it is entirely predictable. This is the daily page: if every band up to 30 days is empty or in hand, nothing will expire by surprise.'
    },

    posture: {
      what: ctx => `One grade per certificate (BAD, WARN, INFO or OK), the worst result of its checks: expiry, key size, SHA-1 signature, private key kept in software or exportable, one certificate shared across machines, lifetime, and readiness for shorter public lifetimes. Public TLS certificates may live at most ${ctx.publicMaxDaysNow ?? 200} days today, 100 days from 2027-03-15 and 47 days from 2029-03-15 (CA/Browser Forum ballot SC-081). The tiles show how much is renewed automatically and how many keys are in hardware.`,
      use: [
        'Sort by Grade and start with BAD: these are real weaknesses (weak key, SHA-1, expired and in use, a lifetime over the public limit).',
        'Then filter Public = yes and Renewal = Manual: every public certificate renewed by hand will soon need renewing every few weeks, so these are the ones to automate first.',
        'Use the Findings column for the reason. Plan replacements; this page never changes a certificate.',
        'Treat the "RSA or ECC keys" tile as a planning number for the post-quantum migration, not as a fault.'
      ],
      examples: [
        'api.contoso.example: BAD, "Key size: RSA 1024". Replace it with an RSA 2048 (or larger) or ECDSA P-256 key at the next renewal, or sooner if it is public.',
        'portal.contoso.example: WARN, "47-day readiness: public, renewed by hand". Move it to ACME before lifetimes drop to 100 days in March 2027.'
      ],
      why: 'Expiry tells you when a certificate breaks. Posture tells you which certificates are weak today or will become unmanageable as lifetimes shrink, so you can fix them on your schedule rather than during an incident.'
    },

    issued: {
      what: 'Every certificate a provider issued, read straight from the certificate authorities (CAs) and public CT logs c360 is connected to, in this column order: status, expiry, provider, issuer, name, where it is installed, and where its private key lives.',
      use: [
        'Filter by Provider to see one CA\'s certificates; every column header sorts and filters like a spreadsheet.',
        'Watch "Installed": "not found" means the CA issued it but no collector finds it installed anywhere. Either it is unused, or it lives somewhere c360 does not read yet.',
        'Open a row for full details, to download the certificate as PEM, or to test it.',
        'Use this list for audits: it is the complete record of what each CA has issued that c360 can see.'
      ],
      examples: [
        'Provider = AD CS, Status = Valid, Installed = "not found": a certificate someone requested and never deployed, or deployed on a server without a collector. Ask the requester, then revoke it if it is unused.',
        'Key = software on vpn.contoso.example: its private key is in a file that can be copied. Consider an HSM or TPM-backed key at the next renewal.'
      ],
      why: 'The CA\'s own record is the source of truth for what exists. Comparing it with where certificates are actually installed finds forgotten, duplicated and unmanaged certificates.'
    },

    hsm: {
      what: 'Every private key held in a hardware security module (HSM): its label, which HSM holds it, its algorithm, whether it can be exported, and the certificates that use it. Keys and certificates are matched by their public key, so a certificate stored anywhere (a file, a Windows store, the CT logs) still links to its key here.',
      use: [
        'Pick one HSM from the HSM filter when you have several.',
        'Check "Exportable": an HSM key that can be exported loses most of its protection. It should say "no".',
        'Read "Certificates for this key" and "Certificate stored": a key with no live certificate may be ready to retire; a key with several certificates is reused across renewals or services.',
        'Open a key for its HSM attributes and object IDs, which the HSM administrator needs for any change.'
      ],
      examples: [
        'Key "app-signing-2026" in HSM partition "prod-pki": RSA 3072, Exportable = no, one valid certificate for signing.contoso.example stored outside the HSM in a file. That is normal: the certificate is public; only the key must stay in hardware.',
        'A key with "Certificates for this key: none": either its certificate expired and was deleted, or the certificate has not been collected yet. Ask the key owner before anyone deletes it.'
      ],
      why: 'A certificate is only as trustworthy as its private key. This page proves which important keys are in hardware that never lets them out, and shows which keys belong to which certificates before an HSM change.'
    },

    allocations: {
      what: 'Where each certificate is installed: the computer, which collector saw it there, and the exact location (certificate store, file path, server address, vault). A certificate found in two or more places is marked shared.',
      use: [
        'Tick "Shared only" to list certificates installed on more than one machine.',
        'Before you renew or revoke a certificate, open it here to get the full list of places the replacement must reach.',
        'Filter Computer to see everything installed on one server before it is rebuilt or retired.'
      ],
      examples: [
        'wildcard *.contoso.example on WEB01, WEB02, LB01 and a cloud vault: one private key copied to four places. A renewal has to reach all four, and a leak on any one exposes all of them. Plan separate certificates per service.',
        'Before retiring SQL01, filter Computer = SQL01 to see which certificates leave with it, and revoke the ones nothing else uses.'
      ],
      why: 'Renewals and revocations fail when a copy is missed. Knowing every place a certificate lives turns "renew it" into a checklist instead of a guess.'
    },

    discovery: {
      what: 'Certificates nobody told c360 about, found two ways. Shadow certificates: live public certificates for your domains, from the public Certificate Transparency (CT) logs, that c360 cannot match to any installed certificate, known key or expected CA. TLS endpoints: the certificate every server on the configured networks presents when c360 completes a TLS handshake with it.',
      use: [
        'Work the Shadow certificates table first: for each one, find out who ordered it, then either connect a collector to where it lives or have it revoked.',
        'In TLS endpoints, look at "Also seen by": "only this sweep" means no other collector knows that certificate. Usually it is a self-signed appliance certificate, or a server whose certificate store c360 does not read yet.',
        'Sort TLS endpoints by Days to catch servers still presenting an expired certificate.',
        '"How discovery works", inside this box, lists the domains, networks and ports this installation actually checks.'
      ],
      examples: [
        'Shadow: shop.contoso.example issued by a public CA you do not use, no key known. A team bought a certificate outside your process; bring it under management and add that CA to the expected list if it is approved.',
        'TLS endpoint 192.0.2.20:443, self-signed, "only this sweep": a printer or storage appliance with its factory certificate. Replace it with one from your internal CA, or record it as accepted.'
      ],
      why: 'Collectors only see the systems they are pointed at. Discovery checks from the outside (public logs) and the network (handshakes) so that unknown certificates show up before they expire unnoticed.'
    },

    secrets: {
      what: 'Every secret c360 can see, by name and location, never by value: secrets in the vaults on each computer, secret files, cloud key vault entries (Azure Key Vault, AWS Secrets Manager and KMS, Google Secret Manager), and app credentials (client secrets, app certificates, SAML signing certificates). Columns: status, expiry, type, where it lives, which computer or tenant, name, when it last changed, and how to rotate it.',
      use: [
        'Sort by Status and deal with Expired, then Expiring.',
        'For secrets with no expiry date, use "Last changed": anything not changed in a year or more is stale and goes on your rotation list.',
        'Open a row for the full location and the rotation steps; app credentials link straight to the identity admin center.',
        'When someone with access leaves, filter by the places they could reach and rotate those secrets.'
      ],
      examples: [
        'App credential "contoso-billing-api client secret", expires in 12 days: create a new secret in the identity admin center, update the app that uses it, then delete the old secret.',
        'Vault secret "smtp-relay" on HOST01, no expiry, last changed 2 years ago: rotate it with the mail team and record the new date.'
      ],
      why: 'Secrets fail the same way certificates do: they expire, go stale or leak, and they are scattered across machines and clouds. One list with locations is what makes rotation possible. c360 never reads a secret value.'
    },

    adcs: {
      what: 'A read-only security audit of Active Directory Certificate Services. Every certificate template is checked against the known AD CS attack paths (ESC1 to ESC16, first published as "Certified Pre-Owned"): can the requester choose the name, can the certificate log on, does anyone approve it, and who can enroll or edit it. The CA is checked for the Microsoft KB5005413 NTLM relay mitigations (HTTPS only, Extended Protection, NTLM off) and for the CA settings attackers look for. The tiles count findings by severity; the evidence links export everything for an auditor.',
      use: [
        'Start with Critical and High findings. Open a row to see what c360 found, who can use it, how to fix it and the reference it comes from.',
        '"Who can use it" matters most: a path open to Domain Users or Authenticated Users means anyone in the forest can use it, so fix those first. A named group is high until you confirm it holds only the people who need it.',
        '"Live: no, not published" means no CA issues that template today. It is low severity, but publishing it later opens the path, so fix or delete it.',
        'Work down the KB5005413 table for each CA: every row should be Pass or Not applicable.',
        'After a fix goes through change control, run the audit again (or wait for the daily run) and check the finding is gone. Download the evidence file for the audit record.'
      ],
      examples: [
        'ESC1, critical, template "Contoso VPN User", who can use it: Domain Users. The requester types the subject and the certificate can log on, so any user can request a certificate as a domain admin. Fix: build the subject from Active Directory, or require manager approval, and limit Enroll to the VPN group.',
        'ESC8, high, /CertSrv on ca01.contoso.example: web enrollment answers over plain HTTP with NTLM. An attacker who makes a domain controller authenticate to them can relay it here and get a certificate for that DC. Fix per KB5005413: require SSL, set Extended Protection to Required, remove NTLM, or remove web enrollment if nobody uses it.'
      ],
      why: 'A misconfigured template or CA is one of the fastest ways from any domain account to domain admin, and the certificate keeps working after the password is reset. This page finds those paths without changing anything, says how to close each one, and keeps a dated, hashed record that shows auditors the PKI is checked and fixed.'
    },

    adcsissued: {
      what: 'Every certificate your AD CS CAs issued that is still valid or expired in the last 30 days, read straight from each CA database (a read-only view, no private keys), and checked for signs of abuse: issued from a template with an attack path, a logon certificate that names someone other than the person who asked for it, a SAN added through request attributes, a request made on behalf of someone else, a logon certificate for a privileged account, a user enrolling for a computer template, and logon certificates without the SID extension.',
      use: [
        'Start with Critical and High findings at the top. A certificate that names someone other than its requester is treated as a possible attack until the requester explains it.',
        'Open a finding to see the requests behind it and the response: confirm with the requester, revoke with approval if nobody can explain it, then close the template path on the AD CS hardening page.',
        'The table below lists the flagged certificates; press "Show all" to search every reviewed certificate, for example by requester or template.',
        'Revoking happens on the CA (certsrv.msc), through your change process. c360 only reads.'
      ],
      examples: [
        'Critical, request 4711 from template "Contoso VPN User": requested by CONTOSO\\jdoe, the SAN says administrator@contoso.example and the certificate can log on. Ask jdoe why; if nobody approved it, revoke it (reason Key Compromise), check domain controller logons with that certificate, and fix the template.',
        'Medium, 12 certificates requested by CONTOSO\\agent01 on behalf of other users: confirm agent01 is an approved enrollment agent and restrict enrollment agents on the CA to the templates they need.'
      ],
      why: 'Template checks say what could go wrong; this page shows whether it already did. A forged logon certificate keeps working after a password reset, so finding it quickly is what turns an AD CS weakness into a contained incident. The same list is the SOC 2 evidence that issued certificates are monitored.'
    },

    adcshealth: {
      what: 'The CA hierarchy of each forest (offline roots, issuing CAs, who signed whom, where each CA certificate is published) and health checks on the CA the audit runs on: CA certificate and CRL expiry, whether every CRL, AIA and OCSP address answers and the CRLs behind them are current, where the CA private key is kept, which algorithms it uses, who holds the CA roles, role separation, and whether CA auditing is on.',
      use: [
        'Read the tree top-down: an offline root should sit at the top with the issuing CA below it. A root that is online, or an issuing CA with no parent, needs a look.',
        'Work the Fail rows first. An expired CRL or an address that does not answer breaks every client that checks revocation.',
        'The offline root CRL has its own warning in its last fifth of life: put the date in the calendar, then power the root on, publish its CRL, copy it out and power it off again.',
        'Check the role table: the people who manage the CA should not also approve certificates, and auditing should cover all seven event groups with the Windows audit policy on.'
      ],
      examples: [
        'Fail, high: http://pki.contoso.example/pki/Contoso%20CA.crt does not answer (404). Copy the CA certificate to the web folder behind that address; clients that build the chain by AIA fail until it is back.',
        'Warn, medium: CA private key in Microsoft Software Key Storage Provider. Anyone with admin rights on the CA can copy it; plan a hardware security module, and until then keep local admin on the CA to the PKI team.'
      ],
      why: 'A PKI fails quietly: a CRL expires on a weekend, a root certificate runs out, a web server stops serving AIA, and suddenly logons, VPN and TLS fail everywhere. Watching expiry, reachability, key protection, roles and auditing in one place is how you stay ahead of that, and it is what an auditor asks to see.'
    },

    adcsfindings: {
      what: 'One tracker for every finding on the AD CS pages: hardening attack paths, failed relay controls, flagged issued certificates and failed CA health checks. Each finding has an owner, the exact fix, a status and dates. The chart shows open findings per day by severity. The audit report gathers scope, method, the SOC 2 criteria it covers, the tracker, the hierarchy and the checks into one page you can print; the evidence pack is the same in files, each with a SHA-256 hash.',
      use: [
        'Open a finding to read the fix, then set its owner and status (Open, In progress, Risk accepted) and add a note such as the change ticket.',
        'Do not mark anything fixed by hand: when a newer audit no longer finds it, c360 closes it with that audit as the closed date. If it comes back, it reopens on its own.',
        'Risk accepted needs a note that says who accepted it, why and until when.',
        'Before an audit, open the report and download the evidence pack; SHA256SUMS lets the auditor check nothing was changed after export.'
      ],
      examples: [
        'ESC1 on "Contoso VPN User", critical, owner PKI team, status In progress, note CHG0042. After the template change, the next daily audit no longer finds it: status Fixed, closed date that audit, and the open line on the chart drops.',
        'Software CA key, medium, Risk accepted: "Accepted by the CISO until 2027-03-31: HSM budget next quarter".'
      ],
      why: 'Finding problems is half of an audit; the other half is showing each one had an owner, a fix and a verified close. The tracker gives you that trail without a separate spreadsheet, and the trend shows the PKI getting safer over time.'
    },

    risk: {
      what: 'One risk register for everything c360 finds: AD CS findings from the tracker, certificate posture problems (weak keys, SHA-1, keys in software, shared certificates, shadow certificates, long lifetimes), certificates that are expired or about to expire, and Detections alerts. The chart shows open items per day by area, the bars show items opened and closed each week, and the tables measure time to closure against a fix-by target per severity. The report and the evidence pack (each file with a SHA-256 hash) are the audit record of that trend.',
      use: [
        'Start with the tiles: the risk score and how it moved over 30 days, then the items past their fix-by date. Those are what an auditor asks about first.',
        'Read "By area" to see where the risk sits, and press an area to open the page where its items are worked: Findings and audit report, Posture, Expiry or Detections.',
        'Owners, status and notes are set where each item lives; this page only reads. Nothing is closed by hand: an item closes when a newer audit or the inventory no longer shows it, and reopens if it comes back.',
        'Before an audit, open the risk trend report and download the evidence pack; SHA256SUMS lets the auditor check nothing was changed after export.'
      ],
      examples: [
        'Risk score 64, down from 112 thirty days ago: the AD CS line dropped after the ESC1 template fix and two expired certificates were renewed. The report shows both closes with their dates.',
        'High, "Expires in 5 days" on www.contoso.example, first seen 26 days ago, fix by 30 days: still on time. If it is not renewed by then it turns overdue and appears under "Past the fix-by date" in the report.'
      ],
      why: 'Finding problems once is easy; showing that risk goes down over time, that each item was closed within an agreed time and that the closes are verified is what SOC 2 monitoring (CC4.1, CC4.2) asks for. This page gives that trend and its evidence without a separate spreadsheet.'
    },

    pqc: {
      what: 'Post-quantum readiness, scored against the NSA advisory "Immediate Actions to Push Toward Post-Quantum" (December 2026) and CNSA 2.0. For every certificate provider c360 reads: what it can issue today, classical (RSA sizes, ECDSA curves) and post-quantum (ML-DSA, ML-KEM), from the vendor documentation, plus what it actually issued here. For every provider endpoint and every TLS service the TLS sweep found: a live check of the TLS versions, cipher suites and key exchange groups the server accepts, including the ML-KEM hybrids.',
      use: [
        'Read the tiles: how many endpoints are CNSA 2.0 ready (ML-KEM-1024), post-quantum hybrid (ML-KEM-768), classical only or legacy, and how many certificates and CA keys are below CNSA 1.0.',
        'Press a provider to see its key types with their NSA class, its post-quantum status and the vendor source, the CA keys checked against the NSA root rule (RSA 3072 or P-384), and its endpoint check.',
        'Press a TLS service to see every accepted version, suite and group, and the exact NSA finding for each. Fix the Legacy ones first, then add ML-KEM to the Classical ones.',
        'Every column header in the tables is a dropdown: sort, search the values and tick the ones to show. In Certificate providers, key types and algorithms are listed one by one, so you can pick every provider that can issue ML-DSA-87.',
        'Use the two scored tables (TLS cipher suites and key exchange groups) to pick what your servers should offer: each shows what IANA, Mozilla, NIST, BSI and NSA CNSA say and a 0-100 safety score averaged from them. Only the ML-KEM groups are quantum-safe.',
        'The check runs once a day. After a change, press "Run the PQC check now" to confirm it. It only sends TLS ClientHellos (like the TLS sweep): no login, nothing changed on the server.'
      ],
      examples: [
        'www.contoso.example:443: TLS 1.2 and 1.3, groups X25519MLKEM768, x25519, secp256r1: "Post-quantum hybrid". Next step for CNSA 2.0: offer SecP384r1MLKEM1024 and the TLS_AES_256_GCM_SHA384 suite.',
        'Issuing CA on RSA 2048 under a root on RSA 2048: both flagged under NSA action 3. The CA can issue ML-DSA-87 only from a new CA install, so the plan is a new PQC issuing CA, not a renewal of the old one.'
      ],
      why: 'NSA expects owners of systems to inventory their cryptography, move TLS to 1.3 with post-quantum key exchange, stand up post-quantum CAs and replace certificates on quantum-vulnerable keys. This page turns that advisory into a list per provider and per server, and shows progress every day.'
    },

    pqcplan: {
      what: 'The answer to "why can\'t we just switch our existing CA to post-quantum?". An AD CS CA keeps the key algorithm it was installed with, ML-DSA needs a new install on an up-to-date Windows Server 2025 under an ML-DSA root, and ML-DSA certificates are signature only and need clients that can validate them. The page lists every CA c360 read from AD CS with its key and whether it can go PQC, the reasons with their sources, the options, and the plan that works: a PQC hierarchy next to the classical one.',
      use: [
        'Read "Your CAs today": every CA with a classical key (RSA or ECDSA) is marked "cannot be converted". An ML-DSA key means that CA is already post-quantum.',
        'Read the reasons in order; each says what it means for your CA and links to the Microsoft source.',
        'Use "The options" table when someone proposes a shortcut, and the plan to agree the order of the move. Track the progress on PQC readiness.'
      ],
      examples: [
        'Issuing CA with an RSA 4096 key under an RSA 4096 root: "Classical key: cannot be converted". Build an ML-DSA root and issuing CA next to it; keep domain controller, Kerberos, EFS and Secure Email templates on the RSA CA.',
        'A new ML-DSA-87 issuing CA under an ML-DSA-87 offline root: "Already post-quantum". Publish only signature templates (web server, computer, user signature, code signing) on it.'
      ],
      why: 'Going post-quantum is often pictured as a setting on the CA that already exists. It is not, and trying to force it (reinstalling the CA, or hanging an ML-DSA CA under an RSA root) breaks revocation or leaves the chain quantum-vulnerable. This page gives the reasons and the safe plan in one place.'
    },

    detections: {
      what: 'Alerts from hunting rules that look for certificate, private key and app credential abuse: private keys exported to files, certificate theft tools such as Mimikatz or Certipy, rogue root certificates, certutil used as a downloader, new secrets on Entra apps, federation changes, AWS secrets read by a person, new AWS access keys or Google service account keys, KMS keys scheduled for deletion, ACM private keys exported, root sign-ins, powerful Google Cloud roles granted, load balancer certificates swapped, and public certificates for your domains that nobody accounts for. Each rule is mapped to MITRE ATT&CK. The rules run read-only against Microsoft Defender advanced hunting (KQL), the Entra audit log, AWS CloudTrail event history, Google Cloud Admin Activity audit logs and c360\'s own inventory, and look back one day on every collection.',
      use: [
        'Start with the tiles: open alerts, high or critical first. Open an alert to read what happened, the evidence (device, account, command line, file, registry key), why it matters, likely false positives and what to do.',
        'Set the status as you work: Investigating while you look, then Resolved (a real event you dealt with) or False positive. Both need a note saying what you checked, so the next person can follow your reasoning.',
        'Tune a noisy rule with Suppress similar: it hides alerts from that rule on that one device, app or certificate for the days you choose, and keeps your reason and name. Remove a suppression when the reason no longer holds.',
        'Check the Rules table: "Needs permission" means the collector app is missing a read-only Graph permission; the page shows the one command that grants it. Open a rule to copy its KQL into Defender and run it yourself.',
        'The AWS (A) and Google Cloud (G) rules show "Not running" until that cloud is connected; the page shows the one setup command for each.',
        'The MITRE ATT&CK coverage shows which techniques are watched right now and which are not.'
      ],
      examples: [
        'High, "Root certificate added to a trust store" on WEB01 by svc-deploy: the registry key holds the thumbprint. It matches your internal root deployed by Group Policy, so set False positive with the note "internal root, GPO Default Domain Policy" and suppress it on WEB01 for 365 days.',
        'Critical, "Certificate theft or forgery tool" on HOST01: the command line runs certipy req with a template and another user\'s name. Isolate HOST01, revoke the certificate it requested, reset the account and set Investigating with the incident ticket in the note.',
        'Medium, "New secret or certificate on an Entra app" on Contoso Payroll: the app owner rotated the secret two weeks before it expired. Resolved, note "planned rotation, CHG0042".'
      ],
      why: 'Certificates and keys are credentials. Most attacks on them leave traces in endpoint and audit logs long before anything expires or breaks. This page watches for those traces, ties each one to the certificate inventory, and keeps the triage trail (who looked, what they decided, what was tuned out and why) that an incident review or an auditor asks for.'
    },

    adcstargets: {
      what: 'The list of AD CS certificate authorities the audit reads. Each target is one CA: a Hyper-V VM on the Docker host reached by PowerShell Direct (never over the network), or the Docker host itself, with the vault secret that holds its login. Every enabled target is audited once a day, and within 15 minutes of being added or of Run now, and feeds the AD CS hardening, Issued certificates review, CA hierarchy and health, and Findings pages.',
      use: [
        'To audit a new CA or forest: type a name, the VM name, the vault secret name and the owner of its findings, then press Add target.',
        'Store the login once on the Docker host with the Set-Secret command shown (you type the password into Windows; c360 never sees it). The login must be a full PSCredential.',
        'Check Last run: OK with a forest name means it worked; Failed shows why (VM off, login missing, not a CA).',
        'Pause a target to stop auditing it without losing its history; Remove takes it off the list.'
      ],
      examples: [
        'A new forest with CA VM "FAB-CA01": add it with secret "fabrikam-ca-admin", owner "Fabrikam PKI", run Set-Secret on the Docker host, and within 15 minutes its templates, issued certificates and health appear next to the other forests.',
        'Last run Failed: "CA VM FAB-CA01 is Off". Start the VM (the audit never starts or changes one) and press Run now.'
      ],
      why: 'Most organisations have more than one CA, and a forgotten one is the one that gets abused. Making a new CA one form away keeps the audit complete, and the owner on each target is who the findings go to.'
    },

    collectors: {
      what: 'A collector is a small read-only script that reads one source (a certificate authority, a computer\'s certificate stores, an HSM, a cloud vault, public logs, a ticket system) and hands what it found to c360. Each row is one collector\'s latest run: which computer ran it, when, how many certificates, keys, tickets or secret names it found, and any problem it hit. Every other page is built from these results.',
      use: [
        'Check this page first, every day. Every row should be "OK": collected within the last day, with no problems.',
        '"Late" means the collector has not reported for over a day: its schedule stopped or the computer that runs it is off. "Problem" means it ran but could not read everything; the Problems column says why.',
        'A late collector\'s last result stays in c360, but anything that changed since then is missing. A collector with a problem may have reported only part of its source, or nothing: its certificates can drop out of every other page until the next good run. Fix both before you trust other counts.',
        '"Computer (ran on)" is the computer that ran the collector, not where the certificates live. The same collector run on several computers (for example the Windows certificate store collector) gives one row per computer.',
        'DigiCert (CertCentral) and Sectigo (Certificate Manager) appear here only once their API secret is in the vault (digicert-api-key, sectigo-secret); until then they are off and send nothing. Both were built from the vendors\' published API documentation and carry the label "Not tested against a live account" until someone confirms their counts against the vendor\'s console.',
        'Planning to connect something new? Read "Adding a new collector" at the bottom of this page.'
      ],
      examples: [
        'Windows on HOST01 and Windows on WEB01: the Windows collector runs on each computer and reports that computer\'s own certificate stores and keys.',
        'Certificate Transparency, collected 30 hours ago: Late. The container\'s hourly schedule stopped; restart collection, then press Refresh and check the time updates.',
        'DigiCert (CertCentral), Problems: "HTTP 401 ... API key refused": the key in the vault was revoked or mistyped. Create a new key in CertCentral with a role that can only view orders, store it as digicert-api-key, and re-run the host setup.',
        'Thales Luna, Problems: "login failed": the collector could not sign in to the HSM, so its keys are missing from the HSM page. Fix the stored credential and do not retry with guessed passwords: HSM roles lock after a few wrong logins.'
      ],
      why: 'c360 only knows what its collectors read. This page is how you know the inventory is complete, and where each part of it comes from.'
    },

    renewals: {
      what: 'Closed-loop certificate renewals. A renewal moves through stages: waiting for the target computer to make a new key and send its certificate signing request (CSR), waiting for someone to submit the CSR to the CA, issued, and installed. The Renewal agents table lists the computers that can run renewals by themselves.',
      use: [
        'Start a renewal from a certificate: open it on Expiry or Issued and press Renew, choosing the computer that will hold the new key.',
        'The renewal agent on that computer (or a remote run through Defender Live Response) makes a new key in the computer\'s TPM and sends the CSR here. The private key never leaves the computer.',
        'When a row reaches "Waiting for issuance", copy the command shown and submit the CSR to the CA. This step stays with a person by design.',
        'The computer installs the issued certificate and reports back; the row turns "Installed" and the old certificate shows as Replaced on Expiry.',
        'Press Trust only for an agent you have just installed yourself on that computer; Remove stops an agent at once.'
      ],
      examples: [
        'Renew app01.contoso.example to APP01: the agent on APP01 picks it up within 10 minutes, the row shows "Waiting for issuance", you submit the CSR to the internal CA, and within the next run APP01 installs the new certificate with a TPM key.',
        'A new agent shows as Pending: it does nothing until you press Trust, and once trusted it can only act on renewals for its own computer.'
      ],
      why: 'Shorter certificate lifetimes make hand renewals unsustainable. This page shows how a renewal can run end to end with the key made where it is used, while a person still approves what the CA issues.'
    },

    revocations: {
      what: 'Requests to revoke certificates, read from the ticket system, each matched to its certificate by serial number. Before the CA acts, each row shows the blast radius: where the certificate is installed, whether it is shared, and other live certificates on the same private key. After the CA revokes it, "Prove" checks the CA\'s published revocation list (CRL) and its OCSP responder.',
      use: [
        'Read "Installed on" and "same key" before anyone revokes: revocation breaks every place that still uses the certificate. Put a replacement in place first.',
        'Once the CA has revoked it, press "Prove (CRL + OCSP)" to confirm the revocation is published to clients.',
        'Press "Copy evidence" and paste the text into the ticket to close it with proof.',
        'c360 never revokes anything and never writes to the ticket system; the CA owner does the revocation.'
      ],
      examples: [
        'Ticket RITM0010001: revoke serial 3f0a..., reason keyCompromise. c360 shows it installed on WEB01 and WEB02 with one other certificate on the same key. Replace both certificates, then ask the CA to revoke both.',
        'Stage "Not in inventory": the serial matches no certificate c360 has seen. Check the serial in the ticket, or which CA issued it.'
      ],
      why: 'A revocation done blind causes outages, and one never proven may not reach clients. This page makes both visible: what will break before, and evidence of the revocation after.'
    },

    requests: {
      what: 'Where certificate change requests are handled. c360 is the inventory; asking for a new certificate, approving it and delivering it to a computer happens in a separate change tool.',
      use: [
        'Raise new certificate requests in the change tool named below.',
        'After the request is fulfilled, the new certificate shows up on Issued and Allocations once the collectors next run.'
      ],
      examples: [
        'A team needs a certificate for reports.contoso.example on APP02: they raise a change request, it is approved and the enrollment runs on APP02, and you confirm the new certificate appears on Allocations under APP02.'
      ],
      why: 'Keeping requests and approvals in a change tool gives an audit trail, while c360 stays a read-only view that checks the result.'
    },

    certtest: {
      what: 'Run a test on one certificate. The c360 container runs the network checks now: validity, chain to a trusted root, revocation lists (CRL and delta CRL), issuer download (AIA) and OCSP. The Windows script also asks the Docker host to run certutil -verify -urlfetch and check its machine trust stores. Read-only: nothing is issued, revoked or installed.',
      use: [
        'Search for the certificate by name, DNS name or issuer, and pick it. Only certificates c360 holds in full can be tested.',
        'Choose a script: "Everything" for a full check, or the Windows script when an app on Windows reports the problem.',
        'Press Run test and read each line: PASS, WARN, FAIL or INFO. Open "Show checks" for detail.',
        'For every FAIL, Troubleshooting has what to do. The PowerShell commands at the bottom repeat the checks on any Windows PC.'
      ],
      examples: [
        'Someone reports "certificate not trusted" for intranet.contoso.example: run Everything. "Chain: FAIL, issuer not found" means the server does not send its intermediate CA certificate, or the client does not trust your root.',
        '"CRL: FAIL, EXPIRED (next update passed)": the CA has not published a fresh revocation list, so strict clients reject every certificate it issued. Tell the CA owner.'
      ],
      why: 'Most certificate errors come down to a short list of causes. Running the same checks every time finds the cause in minutes instead of hours.'
    },

    issuertest: {
      what: 'Synthetic checks against each certificate authority c360 knows, run from the c360 container: health, the CA certificate\'s own expiry, CRL freshness and signature, OCSP, and ACME availability for public CAs. Read-only: they download lists and status, and never request or revoke a certificate.',
      use: [
        'Press a test button to run that issuer\'s checks now.',
        'Read the overall badge, then each line. A "Validate" line runs a full certificate test on a real certificate from that issuer.',
        'For a FAIL, open Troubleshooting, section "When an issuer test fails".'
      ],
      examples: [
        'Test AD CS: "CRL: WARN, in the last 20% of its validity" is the early warning that CRL publishing has stopped. Fix it before every certificate from that CA starts failing revocation checks.',
        'Test Let\'s Encrypt: "Renewal window (ARI): WARN, RENEW NOW" for portal.contoso.example means the CA asks for an early renewal; renew it today.'
      ],
      why: 'When a CA stops publishing its revocation list or its own certificate nears expiry, every certificate it issued fails at once. Testing the issuers catches that before users do.'
    },

    troubleshooting: {
      what: 'The top 10 PKI troubleshooting steps, in the order to try them. Each step says why it matters, which c360 test automates it, a button that runs that test, and what to do for every failed check the test can report. Issuer test failures and what is not automated yet are at the end.',
      use: [
        'Start with Certificate test: pick the failing certificate and run Everything.',
        'Go down the steps in order and stop at the first one that explains the failure; the index at the top jumps to each step.',
        'Copy the PowerShell commands to repeat a check on the computer where the problem happens.'
      ],
      examples: [
        '"Validity period: FAIL, not valid yet" points to step 1: the client clock is wrong. Run the time commands shown there on that computer.',
        'A browser "name mismatch" error points to step 2: the address users type is not in the certificate\'s Subject Alternative Names. Reissue with the right names; a renewal copies the old ones.'
      ],
      why: 'Every test c360 runs has a known next step for each way it can fail, so a failed check never leaves you guessing.'
    }
  };

  // Collectors page: the "Adding a new collector" guide (a collapsible section the intro links to).
  // Each topic: { id, title, points }. Written from how c360 collectors really work (collectors/, server/model.mjs).
  const COLLECTOR_GUIDE = [
    { id: 'readonly', title: 'Read-only, always', points: [
      'A collector only reads. It never creates, changes, renews, revokes, deletes or restarts anything on the system it reads, not even "just to test".',
      'Give it the narrowest read-only permission the source offers: a read-only role on the CA, list-only access to a cloud key vault, read-only API scopes for a directory, a monitoring user on an appliance.',
      'Never read secret values. For secrets, collect names, locations and dates only. For keys, collect public keys and attributes, never the private key.',
      'Watch for logins that lock: some systems (HSM roles, for example) lock after a few wrong passwords. Stop at the first failed login and report it; never retry with guesses.'
    ] },
    { id: 'credential', title: 'Where its credential lives', points: [
      'Store the collector\'s login in the local secret store of the computer that runs it (a SecretManagement vault, Docker secret or managed identity), never in the config file, the repository or a scheduled task\'s arguments.',
      'Use a dedicated identity for each collector (its own app registration or service account) so it can be audited and revoked on its own.',
      'Put the credential\'s expiry date on your calendar, and make sure the Secrets page lists it so it gets rotated like everything else.',
      'Never print or log the credential, including in error messages.'
    ] },
    { id: 'where', title: 'Which computer runs it', points: [
      'Run the collector where it can reach the source without remoting: c360 never uses PowerShell remoting, WinRM or SSH between computers. Each computer runs its own collectors.',
      'Sources reachable over the network (CAs with an API, cloud services, public logs, TLS endpoints) can run in the c360 container on its schedule.',
      'Sources that only exist on one machine (its Windows certificate stores, its TPM, its local secret vaults) run on that machine, usually as a scheduled task.',
      'The computer that ran it is what the "Computer (ran on)" column shows, so name computers clearly.'
    ] },
    { id: 'schedule', title: 'How often it runs', points: [
      'Hourly suits most sources. Daily is fine for slow-changing ones; anything older than about a day is shown as Late.',
      'Keep each run short. A slow source (a large network sweep, a CA with many thousands of certificates) should page its results and use timeouts, so it never delays the others.',
      'Each run replaces that collector\'s previous result from the same computer, so a certificate that disappears from the source drops off on the next run.'
    ] },
    { id: 'format', title: 'What it hands to c360 (the inbox)', points: [
      'A collector writes one JSON file per run into c360\'s inbox folder, named <collector>-<COMPUTER>.json. Write it to a temporary file first and then rename it, so c360 never reads half a file.',
      'The file follows schema c360.envelope/1: collector, host, collectedAt (an ISO date), and arrays of certificates, keys and errors. Optional arrays carry tickets (requests), app credentials and secret names.',
      'Send each certificate as base64 DER when you can; c360 then works out every field itself. Send parsed fields (sha256, notAfter, dnsNames...) only when the source cannot give the certificate itself.',
      'Give a location for each certificate (store, file path, server address, vault) so the Allocations page can say where it lives.',
      'A file that is not valid JSON or misses a required field is listed under "Rejected inbox files" on this page and ignored; it never breaks the dashboard.'
    ] },
    { id: 'failure', title: 'Failure and staleness', points: [
      'When the source cannot be reached, still write a file, with an empty list and the reason in errors. A file with an error shows up as "Problem"; no file at all only shows up later as "Late".',
      'Report partial failures too (one CA of three unreachable), so nobody mistakes a short list for a complete one.',
      'Keep error messages short and free of secrets; they are shown on this page and on New hire.',
      'Add a "what to do" entry on Troubleshooting for any new test check you add, so every failure has a known next step.'
    ] },
    { id: 'dedupe', title: 'Duplicates and linking', points: [
      'Do not de-duplicate yourself. c360 merges the same certificate seen by several collectors by its SHA-256 fingerprint and keeps every sighting.',
      'Keys and certificates are linked by their public key (SPKI SHA-256). Send the public key with each key when the source allows it; when it cannot, send a key hint (store|label) on the certificate.',
      'Use a collector id that is stable and lower case, and add it to the Collectors page groups and "What it reads" text, so it gets a friendly name.'
    ] },
    { id: 'test', title: 'Testing before it goes live', points: [
      'Run it once by hand on the computer that will run it, and look at the file it writes before c360 reads it.',
      'Check the counts against the source\'s own console (for example the number of issued certificates on the CA).',
      'Then let c360 read it: its row should appear here as OK, and its certificates should show on Issued, Expiry and Allocations.',
      'Add an automated test with fictional sample data (the demo inbox uses contoso.example names), and run npm test and npm run check before opening a pull request.'
    ] }
  ];

  const data = { PAGES, COLLECTOR_GUIDE };
  if (typeof module === 'object' && module.exports) module.exports = data;
  else root.C360_PAGEGUIDE = data;
})(typeof window === 'undefined' ? globalThis : window);
