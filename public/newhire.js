// New hire: the start page for someone who has just been told "you own certificate management" and pointed at c360.
// Static guidance plus two pure functions over the live inventory (what needs you today, what you have), so the page
// talks about this company's real numbers. Data only; app.js renders it.
// Classic script: the browser gets window.C360_NEWHIRE, Node tests get module.exports.
// Write it generically: this file ships in the public repo, so no host names, people, paths or addresses.
(function (root) {
  // A link into c360: { tab, label } opens that page; band picks an Expiry tile first.
  const go = (tab, label, extra = {}) => ({ tab, label, ...extra });

  const INTRO = [
    'Certificates are what let computers prove who they are: the padlock on a website, a server talking to a database, a laptop joining Wi-Fi, an app signing in to the cloud. Each one has an expiry date, and each one depends on a private key that must stay secret. When a certificate expires or its key leaks, things stop working or stop being trustworthy, often all at once and usually at a bad time.',
    'Secrets (passwords, API keys, app client secrets, tokens) have the same problem: they live in many places, they expire or go stale, and someone has to rotate them.',
    'c360 is the one place that lists all of it. Small read-only scripts called collectors read every certificate authority, server, certificate store, hardware key store, cloud vault and secret vault c360 has been pointed at, and this app joins the results: one row per certificate, linked to its key, to every place it is installed, and to its renewal and revocation history. Looking never changes anything.'
  ];

  // What the job is, in plain words, where each part lives in c360, and how often to look.
  const OWN = [
    { job: 'Know every certificate and where it is installed', why: 'You cannot renew or revoke what you do not know about. A certificate installed in three places has to be replaced in all three.',
      where: [go('issued', 'Issued'), go('allocations', 'Allocations'), go('discovery', 'Discovery')], when: 'Weekly' },
    { job: 'Never let a certificate expire while something still uses it', why: 'Expiry is the cause of most certificate outages, and it is entirely predictable.',
      where: [go('expiry', 'Expiry'), go('renewals', 'Renewals')], when: 'Daily' },
    { job: 'Keep the inventory honest', why: 'c360 only knows what its collectors read. If a collector fails, that source silently drops out of every other page.',
      where: [go('collectors', 'Collectors')], when: 'Daily' },
    { job: 'Keep private keys safe', why: 'Whoever holds a private key can impersonate the name in its certificate. Keys in hardware (HSM or TPM) cannot be copied off; keys in software files can.',
      where: [go('hsm', 'HSM'), go('posture', 'Posture')], when: 'Monthly' },
    { job: 'Rotate secrets before they expire, go stale or leak', why: 'A secret nobody has changed in years, or one a former colleague could read, is a door left open.',
      where: [go('secrets', 'Secrets')], when: 'Monthly, and whenever someone with access leaves' },
    { job: 'Retire certificates that must not be trusted any more', why: 'A leaked key or a decommissioned service means telling the world early, through the CA, that the certificate is dead.',
      where: [go('revocations', 'Revocations')], when: 'When a request arrives' },
    { job: 'Fix certificate errors quickly', why: 'When an app says "certificate not trusted" or "name mismatch", people will come to you.',
      where: [go('certtest', 'Certificate test'), go('issuertest', 'Issuer tests'), go('troubleshooting', 'Troubleshooting')], when: 'When something breaks' },
    { job: 'Get ready for shorter certificate lifetimes', why: 'Public TLS certificates are limited to 200 days today, 100 days from March 2027 and 47 days from March 2029. Anything renewed by hand will soon need renewing every few weeks, so it has to be automated.',
      where: [go('posture', 'Posture')], when: 'Quarterly' }
  ];

  // The first week, in order. Each step opens the page it is about.
  const WEEK = [
    { id: 'collectors', day: 'Day 1', title: 'Check that every collector is reporting', link: go('collectors', 'Open Collectors'),
      text: 'Every row should show a time from the last day and "none" under Problems. Fix a failed collector before you trust any other number in c360, because its certificates are missing everywhere else.' },
    { id: 'expired', day: 'Day 1', title: 'Clear the red on Expiry', link: go('expiry', 'Open Expiry, expired first', { band: 'Expired' }),
      text: 'Click the red tiles (expired, and expiring within 7 days). Open each certificate: "Installed at" tells you what will break and where to replace it. Renew it, then confirm the new one shows up. Expired certificates installed nowhere are history and are hidden; nothing depends on them.' },
    { id: 'providers', day: 'Day 2', title: 'Learn who issues your certificates', link: go('issued', 'Open Issued'),
      text: 'Use the Provider filter and the Issuer column to list the certificate authorities (CAs) your company uses. For each one, find out who runs it and how a certificate is requested from it. That list is your escalation path.' },
    { id: 'shared', day: 'Day 2', title: 'Find certificates installed in more than one place', link: go('allocations', 'Open Allocations'),
      text: 'Tick "Shared only". One certificate on several machines means one private key copied around: a renewal has to reach every copy, and a leak on one machine exposes them all. Note them; they are the hardest renewals.' },
    { id: 'posture', day: 'Day 3', title: 'Read the Posture grades', link: go('posture', 'Open Posture'),
      text: 'Start with BAD: weak keys (RSA under 2048 bits), SHA-1 signatures, lifetimes over the public limit. Then the public certificates renewed by hand: these are the ones shorter lifetimes will turn into weekly work.' },
    { id: 'discovery', day: 'Day 3', title: 'Look for certificates nobody told you about', link: go('discovery', 'Open Discovery'),
      text: 'Shadow certificates are public certificates for your domains that c360 cannot match to any server, key or expected CA. Find out who ordered each one. It is either a service you have not connected yet, or a certificate someone got outside your process.' },
    { id: 'secrets', day: 'Day 4', title: 'Walk the secrets list', link: go('secrets', 'Open Secrets'),
      text: 'Every secret c360 can see, by name and location, never the value. Anything expired, expiring, without an expiry date or unchanged for a year goes on your rotation list. Rotate anything your predecessor could read personally.' },
    { id: 'hsm', day: 'Day 4', title: 'See which keys are protected by hardware', link: go('hsm', 'Open HSM'),
      text: 'Keys in a hardware security module (HSM) or a TPM chip cannot be exported. Note which important certificates still keep their private key in a software file; those are candidates to move.' },
    { id: 'test', day: 'Day 5', title: 'Run one certificate test end to end', link: go('certtest', 'Open Certificate test'),
      text: 'Pick any certificate and run "Everything". Read each PASS, WARN and FAIL. This is the same test you will run the first time someone reports a certificate error, so learn it while nothing is on fire.' },
    { id: 'process', day: 'Day 5', title: 'Learn how renewals and revocations flow', link: go('troubleshooting', 'Open Troubleshooting'),
      text: 'Read Troubleshooting once from top to bottom, then look at Renewals (a request moves from "waiting for CSR" to "installed") and Revocations (a request moves from "waiting" to "proven revoked"). Know the steps before you need them.' }
  ];

  // What people will ask you, and where to go.
  const ASKS = [
    { ask: '"Our site shows a certificate warning."', links: [go('certtest', 'Certificate test'), go('troubleshooting', 'Troubleshooting')],
      answer: 'Open Certificate test, search for the site\'s name, pick its certificate and run "Everything". Each failed check links to its fix on Troubleshooting. If the certificate is not in c360 at all, check Discovery and Collectors: something is serving a certificate no collector reads.' },
    { ask: '"A certificate expires next week. Is that ours?"', links: [go('expiry', 'Expiry'), go('renewals', 'Renewals')],
      answer: 'Search for it on Expiry and open it. Provider tells you which CA to renew with, Renewal tells you whether it renews itself (ACME, Windows) or needs a person, and "Installed at" lists every place the new certificate must go. Start the renewal from the certificate (Renew) and follow it on Renewals.' },
    { ask: '"A private key may have leaked. Revoke the certificate."', links: [go('allocations', 'Allocations'), go('revocations', 'Revocations')],
      answer: 'First check where it is installed and whether other certificates share the same key: revoking breaks every one of those places at once. Put a replacement in place, then have the CA revoke the old one. Revocations tracks the request and proves the revocation once the CA publishes it.' },
    { ask: '"The auditors want a list of every certificate and secret."', links: [go('issued', 'Issued'), go('secrets', 'Secrets')],
      answer: 'Issued and Secrets are that list. Every column header filters and sorts like a spreadsheet, and each certificate can be downloaded as PEM from its details panel.' },
    { ask: '"Someone with admin access is leaving."', links: [go('secrets', 'Secrets')],
      answer: 'Filter Secrets by the places that person could reach and rotate those secrets; the rotate column says how for each kind. Check app credentials in the cloud directory too.' },
    { ask: '"We are adding a new CA, server farm or cloud vault."', links: [go('collectors', 'Collectors')],
      answer: 'Until a collector reads it, it is invisible on every page of c360. Plan the collector as part of the project, then confirm its row appears on Collectors without problems.' }
  ];

  // The few words you will hear every day, each tied to where it shows up in c360.
  const TERMS = [
    { term: 'Certificate', means: 'A signed file that ties a name (a website, a server, a user) to a public key for a fixed period.', where: [go('issued', 'Issued')] },
    { term: 'Certificate authority (CA), provider, issuer', means: 'The service that signs certificates. Private CAs (your own) are trusted only inside the company; public CAs are trusted by every browser.', where: [go('issued', 'Issued'), go('issuertest', 'Issuer tests')] },
    { term: 'Private key', means: 'The secret half of the pair. Whoever has it can be the name in the certificate. Never email it or copy it between machines.', where: [go('hsm', 'HSM'), go('posture', 'Posture')] },
    { term: 'HSM and TPM', means: 'Hardware that creates and keeps private keys so they cannot be exported: an HSM is a dedicated device or cloud service, a TPM is the chip in a PC.', where: [go('hsm', 'HSM')] },
    { term: 'Subject alternative name (SAN)', means: 'The list of names a certificate is valid for. Browsers check only this list, so a missing name means a name-mismatch error.', where: [go('troubleshooting', 'Troubleshooting')] },
    { term: 'Chain: root and intermediate', means: 'A certificate is trusted because a CA signed it, and that CA was signed by a root the computer already trusts. A missing link breaks trust even when the certificate itself is fine.', where: [go('certtest', 'Certificate test')] },
    { term: 'Renewal and CSR', means: 'Getting a new certificate before the old one expires. The computer that holds the key sends a certificate signing request (CSR) to the CA; the key never leaves the computer.', where: [go('renewals', 'Renewals')] },
    { term: 'ACME', means: 'The standard for fully automatic renewal, used by Let\'s Encrypt and others. "ACME" in the Renewal column means no person is needed.', where: [go('posture', 'Posture')] },
    { term: 'Revocation, CRL and OCSP', means: 'Telling everyone early that a certificate must not be trusted. The CA publishes a revocation list (CRL) and answers live status checks (OCSP).', where: [go('revocations', 'Revocations')] },
    { term: 'Certificate Transparency (CT) logs', means: 'Public logs of every certificate a public CA issues, for any domain, whoever asked for it.', where: [go('discovery', 'Discovery')] },
    { term: 'Shared and shadow certificates', means: 'Shared: one certificate (and key) installed on several machines. Shadow: a public certificate for your domains that c360 cannot account for.', where: [go('allocations', 'Allocations'), go('discovery', 'Discovery')] },
    { term: 'Secret', means: 'A password, API key, app client secret, token or key file that grants access. c360 shows names, locations and dates, never values.', where: [go('secrets', 'Secrets')] },
    { term: 'Collector', means: 'A read-only script that reads one source (a CA, a certificate store, an HSM, a vault, the network) and hands the result to c360.', where: [go('collectors', 'Collectors')] }
  ];

  // Honest limits, so nobody assumes c360 did something it cannot.
  const LIMITS = [
    'c360 never creates, changes or deletes a certificate, key, CA, HSM object or secret by itself. Every collector is read-only.',
    'It only sees sources a collector reads. A CA, server, appliance or vault with no collector does not exist as far as c360 knows.',
    'A renewal waits at "waiting for issuance" until someone with rights on the CA submits the request. The private key is always made on the computer that will use it.',
    'Revoking happens at the CA, through your company\'s request process. c360 shows what a revocation will break, tracks the request and proves it afterwards.',
    'Secret values never reach c360: only names, locations and dates, so you know what to rotate and where.',
    'Change requests (who may ask for a certificate, approvals) are handled outside c360; the Change requests page says where.'
  ];

  const STALE_HOURS = 26;   // collectors run hourly or daily; more than a day plus slack means one stopped

  // What needs you today, from the live inventory. Each item: { id, n, grade: bad|warn|ok, title, say, link }.
  function today(inv, renewals = [], now = Date.now()) {
    const s = inv?.summary || {}, work = s.expiryWork || {}, sec = s.secrets || {}, rev = s.revocations || {}, post = s.posture || {};
    const cols = inv?.collectors || [];
    const late = c => !c.collectedAt || now - Date.parse(c.collectedAt) > STALE_HOURS * 3600000;
    const broken = cols.filter(c => (c.errors || []).length || late(c));
    const soon = (work['7 days'] || 0) + (work['30 days'] || 0);
    const secretsDue = (sec.expired || 0) + (sec.expiring || 0);
    const waiting = renewals.filter(r => r.stage === 'Waiting for issuance').length;
    const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
    const item = (id, n, badGrade, title, sayBad, sayOk, link) => ({ id, n, grade: n ? badGrade : 'ok', title, say: n ? sayBad : sayOk, link });
    return [
      cols.length
        ? item('collectors', broken.length, 'bad', 'Collectors failing or late',
          `${plural(broken.length, 'collector')} of ${cols.length} reported a problem or has not reported in over a day. Their certificates may be missing from every page: fix these first.`,
          `All ${cols.length} collectors reported in the last day without problems, so the numbers below are complete.`, go('collectors', 'Open Collectors'))
        : { id: 'collectors', n: 0, grade: 'bad', title: 'No collector has reported yet', say: 'c360 is empty until at least one collector runs. Open Collectors to see which ones are set up.', link: go('collectors', 'Open Collectors') },
      item('expired', work.Expired || 0, 'bad', 'Expired and still in use',
        `${plural(work.Expired || 0, 'certificate')} expired but still installed somewhere, or is a CA certificate. Something is broken or about to be.`,
        'No expired certificate is still installed anywhere c360 looks.', go('expiry', 'Open Expiry', { band: 'Expired' })),
      item('soon', soon, (work['7 days'] || 0) ? 'bad' : 'warn', 'Expiring within 30 days',
        `${plural(soon, 'certificate')} expire${soon === 1 ? 's' : ''} within 30 days${work['7 days'] ? `, ${work['7 days']} of them within 7 days` : ''}. Renew them now.`,
        'Nothing expires in the next 30 days.', go('expiry', 'Open Expiry', { band: work['7 days'] ? '7 days' : '30 days' })),
      item('waiting', waiting, 'warn', 'Renewals waiting for you',
        `${plural(waiting, 'renewal')} ${waiting === 1 ? 'has' : 'have'} a CSR ready and ${waiting === 1 ? 'needs' : 'need'} someone to submit it to the CA.`,
        'No renewal is waiting on a person.', go('renewals', 'Open Renewals')),
      item('revocations', rev['Waiting for revocation'] || 0, 'warn', 'Revocation requests open',
        `${plural(rev['Waiting for revocation'] || 0, 'request')} to revoke a certificate ${rev['Waiting for revocation'] === 1 ? 'is' : 'are'} still waiting for the CA.`,
        'No revocation request is waiting.', go('revocations', 'Open Revocations')),
      item('secrets', secretsDue, (sec.expired || 0) ? 'bad' : 'warn', 'Secrets expired or expiring',
        `${plural(secretsDue, 'secret')}${sec.expired ? ` (${sec.expired} already expired)` : ''} expire${secretsDue === 1 ? 's' : ''} within 30 days. Rotate ${secretsDue === 1 ? 'it' : 'them'} and update whatever uses ${secretsDue === 1 ? 'it' : 'them'}.`,
        'No secret with an expiry date runs out in the next 30 days.', go('secrets', 'Open Secrets')),
      item('posture', post.byGrade?.bad || 0, 'warn', 'Certificates graded BAD',
        `${plural(post.byGrade?.bad || 0, 'certificate')} ${post.byGrade?.bad === 1 ? 'has' : 'have'} a serious weakness (expiry, weak key, SHA-1, over-long lifetime). Plan replacements.`,
        'No certificate has a serious weakness.', go('posture', 'Open Posture')),
      item('shadow', s.shadow || 0, 'warn', 'Shadow certificates',
        `${plural(s.shadow || 0, 'public certificate')} for your domains ${s.shadow === 1 ? 'is' : 'are'} not accounted for. Find out who ordered ${s.shadow === 1 ? 'it' : 'them'}.`,
        'Every public certificate for your domains is accounted for.', go('discovery', 'Open Discovery'))
    ];
  }

  // What this company has, from the live inventory: one plain sentence per fact.
  function estate(inv) {
    const s = inv?.summary || {}, cols = inv?.collectors || [], prot = s.keysByProtection || {};
    const providers = Object.entries(s.byProvider || {}).sort((a, b) => b[1] - a[1]);
    const hosts = [...new Set(cols.map(c => c.host).filter(Boolean))];
    const sec = s.secrets || {}, k = sec.byKind || {};
    const sum = (...names) => names.reduce((n, x) => n + (k[x] || 0), 0);
    const out = [];
    out.push({ id: 'certs', text: `${s.certificates || 0} certificates seen by c360, ${s.issued || 0} of them issued by a provider it reads directly.`, link: go('issued', 'Issued') });
    if (providers.length) out.push({ id: 'providers', text: `Providers: ${providers.map(([p, n]) => `${p} (${n})`).join(', ')}.`, link: go('issued', 'Issued') });
    out.push({ id: 'installed', text: `${s.allocated || 0} certificates found installed somewhere; ${s.shared || 0} of them in more than one place.`, link: go('allocations', 'Allocations') });
    out.push({ id: 'keys', text: `${s.keys || 0} private keys known: ${prot.hsm || 0} in an HSM, ${prot.tpm || 0} in a TPM, ${prot.software || 0} in software.`, link: go('hsm', 'HSM') });
    if (s.tlsEndpoints) out.push({ id: 'endpoints', text: `${s.tlsEndpoints} servers answered the network sweep with a certificate.`, link: go('discovery', 'Discovery') });
    out.push({ id: 'secrets', text: `${sec.total || 0} secrets listed: ${sum('vault-secret', 'secret-file')} on computers, ${sum('keyvault-secret', 'keyvault-key', 'keyvault-certificate')} in cloud key vaults, ${sum('app-client-secret', 'app-certificate', 'saml-signing-certificate')} app credentials.`, link: go('secrets', 'Secrets') });
    out.push({ id: 'collectors', text: `${cols.length} collectors, run from ${hosts.length} ${hosts.length === 1 ? 'computer' : 'computers'}.`, link: go('collectors', 'Collectors') });
    return out;
  }

  const data = { INTRO, OWN, WEEK, ASKS, TERMS, LIMITS, STALE_HOURS, today, estate };
  if (typeof module === 'object' && module.exports) module.exports = data;
  else root.C360_NEWHIRE = data;
})(typeof window === 'undefined' ? globalThis : window);
