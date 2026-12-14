// Synthetic tests (read-only): certificate tests (CRL / AIA / OCSP / chain) and issuer tests (AD CS, OpenBao,
// Let's Encrypt). They run inside the c360 container; checks that need Windows (machine trust stores,
// certutil -verify -urlfetch) are queued for the host runner on the Windows Docker host (see hostqueue.mjs). Nothing here issues,
// revokes or changes anything: GET/POST of public PKI endpoints only.
import { certInfo, issuedBy, parseCrl, ocspRequest, parseOcspResponse, ariCertId, toDer } from './pkix.mjs';

const DAY = 86400_000;
// Name of the Windows Docker host (compose.yaml C360_HOST, from .env); only used in labels.
const HOST = process.env.C360_HOST || 'the Docker host';
export const SCRIPTS = {
  full: { name: 'Everything: properties, chain, CRL, AIA, OCSP', parts: ['chain', 'crl', 'aia', 'ocsp'] },
  crl: { name: 'CRL / CDP: download each CRL, check freshness, signature and whether this certificate is listed', parts: ['crl'] },
  aia: { name: 'AIA: download the issuer certificate and build the chain', parts: ['aia', 'chain'] },
  ocsp: { name: 'OCSP: ask the responder for this certificate\'s status', parts: ['ocsp'] },
  windows: { name: `Windows on ${HOST}: certutil -verify -urlfetch and machine trust store check`, parts: [], host: true }
};

const check = (name, status, detail, extra = {}) => ({ name, status, detail, ...extra });
const days = ms => Math.round(ms / DAY * 10) / 10;

export async function fetchBytes(url, { fetchImpl = fetch, method = 'GET', body, headers, timeoutMs = 10000, max = 32 * 1024 * 1024 } = {}) {
  const started = Date.now();
  if (!/^https?:\/\//i.test(url)) return { ok: false, error: `${url.split(':')[0].toUpperCase()} URL: not fetched from the container (needs a domain-joined Windows PC)`, ms: 0, skipped: true };
  try {
    const res = await fetchImpl(url, { method, body, headers, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > max) return { ok: false, status: res.status, error: `response larger than ${max} bytes`, ms: Date.now() - started };
    return { ok: res.ok, status: res.status, type: res.headers.get('content-type') || '', buf, ms: Date.now() - started };
  } catch (err) {
    const code = err.cause?.code || err.code || err.name;
    const why = code === 'ENOTFOUND' ? 'name does not resolve from the container' : code === 'TimeoutError' ? `no answer in ${timeoutMs / 1000}s` : err.cause?.message || err.message;
    return { ok: false, error: `${code}: ${why}`, ms: Date.now() - started };
  }
}

function properties(c) {
  const x = c.x;
  return {
    Subject: x.subject.replace(/\n/g, ', '), Issuer: x.issuer.replace(/\n/g, ', '), Serial: c.serial,
    'Valid from': new Date(x.validFrom).toISOString(), 'Valid to': new Date(x.validTo).toISOString(),
    'Subject alternative names': x.subjectAltName || '', 'Key usage': (x.keyUsage || []).join(', '),
    'Key': `${x.publicKey.asymmetricKeyType}${x.publicKey.asymmetricKeyDetails?.modulusLength ? ` ${x.publicKey.asymmetricKeyDetails.modulusLength}` : ''}${x.publicKey.asymmetricKeyDetails?.namedCurve ? ` ${x.publicKey.asymmetricKeyDetails.namedCurve}` : ''}`,
    'CA': x.ca ? 'yes' : 'no', 'SHA-1 thumbprint': x.fingerprint.replace(/:/g, ''), 'SHA-256': x.fingerprint256.replace(/:/g, ''),
    'Subject key ID': c.ski?.toString('hex') || '', 'Authority key ID': c.aki?.toString('hex') || '',
    'CRL distribution points': c.cdp.join('\n'), 'AIA CA issuers': c.caIssuers.join('\n'), 'OCSP': c.ocsp.join('\n')
  };
}

// Issuer candidates: inventory certificates (with DER) whose subject is this certificate's issuer, then AIA downloads.
async function findIssuer(cert, pool, opts, checks, record) {
  const local = pool.filter(p => p.x.subject === cert.x.issuer).find(p => issuedBy(cert, p));
  if (local) return local;
  for (const url of cert.caIssuers) {
    const r = await fetchBytes(url, opts);
    if (!r.ok) { if (record) checks.push(check(`AIA ${url}`, 'fail', r.error || `HTTP ${r.status}`, { ms: r.ms })); continue; }
    try {
      const got = certInfo(r.buf);
      const ok = issuedBy(cert, got);
      if (record) checks.push(check(`AIA ${url}`, ok ? 'pass' : 'fail', ok ? `issuer certificate downloaded (${got.x.subject.replace(/\n/g, ', ')}, expires ${new Date(got.x.validTo).toISOString().slice(0, 10)})` : 'downloaded certificate did not sign this certificate', { ms: r.ms }));
      if (ok) { pool.push(got); return got; }
    } catch (err) {
      if (record) checks.push(check(`AIA ${url}`, 'warn', `downloaded ${r.buf.length} bytes (${r.type}) but could not read a certificate: ${err.message}. A PKCS#7 (.p7c) bundle is valid but not parsed here.`, { ms: r.ms }));
    }
  }
  return null;
}

export async function buildChain(cert, pool, opts = {}, checks = [], record = false) {
  const chain = [cert];
  let cur = cert;
  for (let i = 0; i < 6 && !cur.selfIssued; i++) {
    const up = await findIssuer(cur, pool, opts, checks, record && i === 0);
    if (!up) break;
    chain.push(up); cur = up;
  }
  return { chain, complete: cur.selfIssued && issuedBy(cur, cur) };
}

async function crlChecks(cert, issuer, opts, now) {
  const out = [];
  if (!cert.cdp.length) return [check('CRL distribution points', cert.selfIssued ? 'info' : 'warn', cert.selfIssued ? 'none (normal for a root)' : 'this certificate names no CRL; revocation can only be checked by OCSP')];
  const seen = new Set();
  const queue = cert.cdp.map(u => ({ url: u, kind: 'CRL' }));
  while (queue.length) {
    const { url, kind } = queue.shift();
    if (seen.has(url)) continue;
    seen.add(url);
    const r = await fetchBytes(url, opts);
    if (r.skipped) { out.push(check(`${kind} ${url}`, 'info', r.error)); continue; }
    if (!r.ok) { out.push(check(`${kind} ${url}`, 'fail', r.error || `HTTP ${r.status}`, { ms: r.ms })); continue; }
    try {
      const crl = parseCrl(r.buf, issuer?.x.publicKey || null);
      const left = crl.nextUpdate ? Date.parse(crl.nextUpdate) - now.getTime() : null;
      const window = crl.nextUpdate ? Date.parse(crl.nextUpdate) - Date.parse(crl.thisUpdate) : null;
      const listed = crl.revoked.find(e => e.serial === cert.serial.replace(/^(00)+(?=.)/, ''));
      const status = listed || left !== null && left < 0 || crl.signatureOk === false ? 'fail' : left !== null && left < window * 0.2 ? 'warn' : 'pass';
      out.push(check(`${crl.delta ? 'Delta CRL' : kind} ${url}`, status, [
        `published ${crl.thisUpdate}`, crl.nextUpdate ? `next update ${crl.nextUpdate} (${left < 0 ? `EXPIRED ${days(-left)} days ago` : `${days(left)} days left`})` : 'no next update',
        `${crl.revoked.length} revoked entries`, crl.crlNumber ? `CRL number ${crl.crlNumber}` : null,
        crl.signatureOk === true ? 'signature verified with the issuer key' : crl.signatureOk === false ? 'SIGNATURE DOES NOT MATCH THE ISSUER' : `signature not checked (${crl.signatureNote})`,
        listed ? `THIS CERTIFICATE IS REVOKED (since ${listed.date})` : 'this certificate is not listed', `${crl.size} bytes`
      ].filter(Boolean).join('; '), { ms: r.ms }));
      for (const f of crl.freshest) queue.push({ url: f, kind: 'Delta CRL' });
    } catch (err) {
      out.push(check(`${kind} ${url}`, 'fail', `downloaded ${r.buf.length} bytes (${r.type}) but it is not a DER CRL: ${err.message}`, { ms: r.ms }));
    }
  }
  return out;
}

async function ocspChecks(cert, issuer, opts, isLetsEncrypt) {
  if (!cert.ocsp.length) return [check('OCSP', 'info', isLetsEncrypt ? 'no OCSP URL: expected, Let\'s Encrypt stopped OCSP in 2025 and relies on CRLs' : 'this certificate names no OCSP responder')];
  if (!issuer) return [check('OCSP', 'warn', 'issuer certificate not found, so no OCSP request can be built (it needs the issuer\'s name and key hash)')];
  const out = [];
  for (const url of cert.ocsp) {
    const r = await fetchBytes(url, { ...opts, method: 'POST', body: ocspRequest(cert, issuer), headers: { 'content-type': 'application/ocsp-request' } });
    if (r.skipped || !r.ok) { out.push(check(`OCSP ${url}`, r.skipped ? 'info' : 'fail', r.error || `HTTP ${r.status}`, { ms: r.ms })); continue; }
    try {
      const o = parseOcspResponse(r.buf, issuer.x.publicKey);
      if (o.responseStatus !== 'successful') { out.push(check(`OCSP ${url}`, 'fail', `responder answered "${o.responseStatus}"`, { ms: r.ms })); continue; }
      out.push(check(`OCSP ${url}`, o.certStatus === 'good' ? 'pass' : 'fail',
        [`status ${o.certStatus.toUpperCase()}`, o.revokedAt ? `revoked ${o.revokedAt}` : null, `produced ${o.producedAt}`, o.nextUpdate ? `valid until ${o.nextUpdate}` : null,
          o.signedByIssuer ? 'signed by the issuing CA' : 'signed by a delegated OCSP signer (signature not checked here)'].filter(Boolean).join('; '), { ms: r.ms }));
    } catch (err) { out.push(check(`OCSP ${url}`, 'fail', `could not read the response: ${err.message}`, { ms: r.ms })); }
  }
  return out;
}

export function commandsFor(cert, chain, name) {
  const file = `$HOME\\Downloads\\${name}.pem`;
  const thumbs = chain.map(c => c.x.fingerprint.replace(/:/g, ''));
  const cmds = [
    { label: '1. Save the certificate (Download PEM on this page), then dump every field', cmd: `certutil -dump "${file}"` },
    { label: '2. Build the chain and fetch every CRL, AIA and OCSP URL (the single most useful PKI command)', cmd: `certutil -verify -urlfetch "${file}"` },
    { label: '3. Same check with .NET, the way most Windows apps see it', cmd: `$c = [Security.Cryptography.X509Certificates.X509Certificate2]::new("${file}")\n$ch = [Security.Cryptography.X509Certificates.X509Chain]::new($true)   # $true = machine context\n$ch.ChainPolicy.RevocationMode = 'Online'; $ch.ChainPolicy.RevocationFlag = 'EntireChain'\n$ch.Build($c); $ch.ChainStatus | Format-Table Status, StatusInformation\n$ch.ChainElements.Certificate | Format-Table Subject, Thumbprint, NotAfter` },
    { label: '4. Is each chain certificate trusted (Root) or present (Intermediate) in this computer\'s stores?', cmd: `$t = @(${thumbs.map(t => `'${t}'`).join(', ')})\nGet-ChildItem Cert:\\LocalMachine\\Root, Cert:\\LocalMachine\\AuthRoot, Cert:\\LocalMachine\\CA, Cert:\\LocalMachine\\Disallowed |\n  Where-Object Thumbprint -in $t | Format-Table PSParentPath, Subject, Thumbprint, NotAfter` },
    ...cert.cdp.filter(u => /^https?:/i.test(u)).map((u, i) => ({ label: `5.${i + 1} Download and read this CRL`, cmd: `Invoke-WebRequest '${u}' -OutFile "$env:TEMP\\c360.crl"; certutil -dump "$env:TEMP\\c360.crl"` })),
    ...cert.caIssuers.filter(u => /^https?:/i.test(u)).map((u, i) => ({ label: `6.${i + 1} Download the issuer certificate (AIA)`, cmd: `Invoke-WebRequest '${u}' -OutFile "$env:TEMP\\c360-issuer.cer"; certutil -dump "$env:TEMP\\c360-issuer.cer"` })),
    { label: '7. Interactive URL retrieval tool (shows each CDP/AIA/OCSP fetch and its result)', cmd: `certutil -URL "${file}"` },
    { label: '8. CAPI2 log: Windows\' own record of chain building and revocation fetches (enable once as admin, then read)', cmd: `wevtutil sl Microsoft-Windows-CAPI2/Operational /e:true    # admin, one-time\nGet-WinEvent -LogName Microsoft-Windows-CAPI2/Operational -MaxEvents 50 |\n  Where-Object Id -in 11, 30, 41, 53, 90 | Format-Table TimeCreated, Id, Message -Wrap` }
  ];
  if (/DNS:/.test(cert.x.subjectAltName || '')) {
    const dns = (cert.x.subjectAltName.match(/DNS:([^,\s]+)/) || [])[1];
    cmds.splice(3, 0, { label: '3b. PKI health check for TLS use (chain, revocation, name match)', cmd: `Test-Certificate -Cert (Get-PfxCertificate "${file}") -Policy SSL -DNSName '${dns}' -AllowUntrustedRoot:$false` });
  }
  return cmds;
}

// One certificate, one script. `pool` = certInfo of every inventory certificate with DER (issuer lookup).
export async function testCertificate(der, scriptId, { pool = [], fetchImpl = fetch, now = new Date(), name = 'certificate' } = {}) {
  const script = SCRIPTS[scriptId] || SCRIPTS.full;
  const opts = { fetchImpl };
  const cert = certInfo(der);
  const checks = [];
  const nb = Date.parse(cert.x.validFrom), na = Date.parse(cert.x.validTo);
  checks.push(check('Validity period', now < nb ? 'fail' : now > na ? 'fail' : na - now.getTime() < 30 * DAY ? 'warn' : 'pass',
    now > na ? `expired ${days(now - na)} days ago` : now < nb ? 'not valid yet' : `${days(na - now.getTime())} days left (of ${days(na - nb)})`));
  const isLE = /O=Let's Encrypt/i.test(cert.x.issuer.replace(/\n/g, ','));
  const parts = new Set(script.parts);
  const { chain, complete } = await buildChain(cert, [...pool], opts, checks, parts.has('aia'));
  const issuer = chain[1] || (cert.selfIssued ? cert : null);
  if (parts.has('chain') || parts.has('aia')) {
    checks.push(check('Chain', complete ? 'pass' : 'warn',
      `${chain.map(c => c.x.subject.replace(/\n/g, ', ')).join('  ->  ')}${complete ? '  (ends at a self-signed root)' : '  (incomplete: issuer not found in the inventory or by AIA)'}`));
    for (const c of chain.slice(1)) {
      const left = Date.parse(c.x.validTo) - now.getTime();
      checks.push(check(`CA certificate ${c.x.subject.replace(/\n/g, ', ')}`, left < 0 ? 'fail' : left < 180 * DAY ? 'warn' : 'pass', `expires ${new Date(c.x.validTo).toISOString().slice(0, 10)} (${days(left)} days)`));
    }
  }
  if (parts.has('crl')) checks.push(...await crlChecks(cert, issuer, opts, now));
  if (parts.has('ocsp')) checks.push(...await ocspChecks(cert, issuer, opts, isLE));
  if (script.host) checks.push(check('Windows checks', 'info', `queued for the ${HOST} host runner; results appear below when it picks the request up (within 2 minutes)`));
  return { kind: 'certificate', script: scriptId, scriptName: script.name, ranAt: new Date().toISOString(), ranOn: 'c360 container',
    properties: properties(cert), checks, commands: commandsFor(cert, chain, name),
    chainPem: chain.map(c => ({ subject: c.x.subject.replace(/\n/g, ', '), sha1: c.x.fingerprint.replace(/:/g, ''), pem: c.x.toString() })) };
}

function summary(checks) {
  return checks.some(c => c.status === 'fail') ? 'fail' : checks.some(c => c.status === 'warn') ? 'warn' : 'pass';
}

// ---- Issuer tests ----
// inv = buildInventory() result; cfg = tests section of the collector config.
export async function testIssuer(kind, inv, cfg = {}, { fetchImpl = fetch, now = new Date() } = {}) {
  const opts = { fetchImpl };
  const pool = inv.certificates.filter(c => c.der).map(c => { try { return Object.assign(certInfo(c.der), { inv: c }); } catch { return null; } }).filter(Boolean);
  const checks = [];
  const probeChecks = async (probes, label) => {
    for (const p of probes) {
      const r = await testCertificate(p.der, 'full', { pool, fetchImpl, now });
      checks.push(check(`${label}: ${p.x.subject.replace(/\n/g, ', ')}`, summary(r.checks), `${r.checks.length} checks, see below`, { group: r.checks }));
    }
  };
  if (kind === 'adcs') {
    // AD CS has no anonymous HTTP API; the synthetic transaction is "can a client validate an AD CS certificate":
    // CRL/AIA/OCSP of real AD CS-issued certificates c360 has DER for (for example an HSM-backed app certificate, Windows store certs).
    const names = (cfg.adcs?.caNames || []).map(s => s.toLowerCase());
    const adcsIssuers = new Set(inv.certificates.filter(c => c.provider === 'AD CS').map(c => c.issuerCommonName).filter(Boolean));
    const probes = pool.filter(p => !p.isCA && !p.selfIssued && Date.parse(p.x.validTo) > now.getTime()
      && (adcsIssuers.has(p.inv.issuerCommonName) || names.some(n => p.x.issuer.toLowerCase().includes(n)))).slice(0, 3);
    checks.push(check('AD CS certificates in the inventory', adcsIssuers.size ? 'pass' : 'warn', `${inv.certificates.filter(c => c.provider === 'AD CS').length} issued certificates from ${adcsIssuers.size} CA(s); ${probes.length} with full DER to test`));
    for (const u of cfg.adcs?.urls || []) {
      const r = await fetchBytes(u, opts);
      checks.push(check(`Configured URL ${u}`, r.skipped ? 'info' : r.ok ? 'pass' : 'fail', r.error || `HTTP ${r.status}, ${r.buf?.length ?? 0} bytes`, { ms: r.ms }));
    }
    if (!probes.length) checks.push(check('Probe certificate', 'warn', 'no current AD CS-issued certificate with DER found; add one to the file collector or set tests.adcs.caNames'));
    await probeChecks(probes, 'Validate');
    checks.push(check('CA service (DCOM)', 'info', 'certutil -ping needs a domain-joined PC; run it on a domain controller or the CA: certutil -config - -ping'));
  } else if (kind === 'openbao') {
    const base = (cfg.openbao?.url || 'http://host.docker.internal:8200').replace(/\/$/, ''), mount = cfg.openbao?.mount || 'pki';
    const h = await fetchBytes(`${base}/v1/sys/health`, opts);
    const hs = { 200: 'initialized, unsealed, active', 429: 'unsealed standby', 472: 'DR secondary', 473: 'performance standby', 501: 'NOT initialized', 503: 'SEALED' }[h.status];
    let body = {}; try { body = JSON.parse(h.buf?.toString() || '{}'); } catch { /* not JSON */ }
    checks.push(check(`Health ${base}/v1/sys/health`, h.status === 200 ? 'pass' : h.status === 429 || h.status === 473 ? 'warn' : 'fail',
      h.error || `HTTP ${h.status}: ${hs || 'unexpected'}${body.version ? `; version ${body.version}` : ''}`, { ms: h.ms }));
    let ca = null;
    const c = await fetchBytes(`${base}/v1/${mount}/ca`, opts);
    if (c.ok) {
      try {
        ca = certInfo(c.buf);
        const left = Date.parse(ca.x.validTo) - now.getTime();
        checks.push(check(`CA certificate ${base}/v1/${mount}/ca`, left < 0 ? 'fail' : left < 180 * DAY ? 'warn' : 'pass', `${ca.x.subject.replace(/\n/g, ', ')}; expires ${new Date(ca.x.validTo).toISOString().slice(0, 10)} (${days(left)} days)`, { ms: c.ms }));
      } catch (err) { checks.push(check(`CA certificate ${base}/v1/${mount}/ca`, 'fail', `not a certificate: ${err.message}`)); }
    } else checks.push(check(`CA certificate ${base}/v1/${mount}/ca`, 'fail', c.error || `HTTP ${c.status}`, { ms: c.ms }));
    const r = await fetchBytes(`${base}/v1/${mount}/crl`, opts);
    if (r.ok) {
      try {
        const crl = parseCrl(r.buf, ca?.x.publicKey || null);
        const left = crl.nextUpdate ? Date.parse(crl.nextUpdate) - now.getTime() : null;
        checks.push(check(`CRL ${base}/v1/${mount}/crl`, left !== null && left < 0 || crl.signatureOk === false ? 'fail' : 'pass',
          `published ${crl.thisUpdate}; next update ${crl.nextUpdate || 'none'}${left !== null ? ` (${left < 0 ? 'EXPIRED' : `${days(left)} days left`})` : ''}; ${crl.revoked.length} revoked; ${crl.signatureOk ? 'signature verified' : crl.signatureOk === false ? 'SIGNATURE MISMATCH' : 'signature not checked'}`, { ms: r.ms }));
      } catch (err) { checks.push(check(`CRL ${base}/v1/${mount}/crl`, 'fail', `not a DER CRL: ${err.message}`)); }
    } else checks.push(check(`CRL ${base}/v1/${mount}/crl`, 'fail', r.error || `HTTP ${r.status}`, { ms: r.ms }));
    const a = await fetchBytes(`${base}/v1/${mount}/acme/directory`, opts);
    checks.push(check('ACME directory', a.ok ? 'pass' : 'info', a.ok ? 'ACME is enabled on this mount' : `not enabled (${a.error || `HTTP ${a.status}`}); cert-manager uses the token API instead`, { ms: a.ms }));
    const issued = inv.certificates.filter(x => x.provider === 'OpenBao');
    const live = issued.filter(x => x.status === 'Valid' || x.status === 'Expiring').length;
    checks.push(check('OpenBao certificates in the inventory', 'info', `${issued.length} seen, ${live} currently valid (the rest are expired short-lived certificates)`));
  } else if (kind === 'letsencrypt') {
    let ari = null;
    for (const [label, url] of [['Production', 'https://acme-v02.api.letsencrypt.org/directory'], ['Staging', 'https://acme-staging-v02.api.letsencrypt.org/directory']]) {
      const r = await fetchBytes(url, opts);
      let d = {}; try { d = JSON.parse(r.buf?.toString() || '{}'); } catch { /* not JSON */ }
      checks.push(check(`ACME ${label} ${url}`, r.ok && d.newOrder ? 'pass' : 'fail', r.error || (d.newOrder ? `directory OK${d.renewalInfo ? ', renewal info (ARI) available' : ''}` : `HTTP ${r.status}, no newOrder`), { ms: r.ms }));
      if (label === 'Production') ari = d.renewalInfo;
    }
    const le = pool.filter(p => /O=Let's Encrypt/.test(p.x.issuer) && !/STAGING/.test(p.x.issuer) && !p.isCA && Date.parse(p.x.validTo) > now.getTime());
    const unique = [...new Map(le.map(p => [p.x.fingerprint256, p])).values()];
    if (!unique.length) checks.push(check('Let\'s Encrypt certificates', 'warn', 'no current Let\'s Encrypt certificate with DER in the inventory'));
    for (const p of unique) {
      const id = ariCertId(p);
      if (ari && id) {
        const r = await fetchBytes(`${ari.replace(/\/$/, '')}/${id}`, opts);
        let w = null; try { w = JSON.parse(r.buf?.toString() || 'null')?.suggestedWindow; } catch { /* not JSON */ }
        const due = w && now.getTime() >= Date.parse(w.start);
        checks.push(check(`Renewal window (ARI) ${p.x.subject.replace(/\n/g, ', ')}`, !w ? 'fail' : due ? 'warn' : 'pass',
          w ? `Let's Encrypt suggests renewing between ${w.start.slice(0, 16)} and ${w.end.slice(0, 16)} UTC${due ? ' (RENEW NOW)' : ''}` : r.error || `HTTP ${r.status}`, { ms: r.ms }));
      }
    }
    await probeChecks(unique, 'Validate');
  } else {
    throw Object.assign(new Error(`unknown issuer ${kind}`), { status: 404 });
  }
  return { kind: 'issuer', issuer: kind, ranAt: new Date().toISOString(), ranOn: 'c360 container', status: summary(checks.flatMap(c => c.group || [c])), checks };
}

export { toDer };
