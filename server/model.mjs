// c360 data model: turns collector envelopes into one inventory of certificates and keys.
//
// Certificates and keys are separate entities on purpose. A key pair can back many certificates (renewal with
// the same key, cross-signing), and a key can exist with no certificate at all (a fresh HSM key). The link
// between them is the SHA-256 of the SubjectPublicKeyInfo (SPKI): the same value Cert Spotter calls
// pubkey_sha256. When a source can't give the SPKI, a collector may send a keyHint ("<store>|<pair label>").
import { X509Certificate, createHash } from 'node:crypto';
import { signatureHashOf } from './pkix.mjs';
import { applyPosture } from './posture.mjs';
import { cleanCredential, credentialNow, summarizeCredentials } from './entra.mjs';
import { cleanSecret, secretRows, summarizeSecrets } from './secrets.mjs';
import { cleanAdcs, auditAdcsForests } from './adcs.mjs';

export const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const EXPIRING_DAYS = 30;

// Issuing providers: sources that read a CA's own records (what the CA says it issued).
// Allocation sources: places where a certificate is actually installed or stored.
export const ISSUER_SOURCES = { adcs: 'AD CS', ejbca: 'EJBCA', ct: 'Public CA (CT logs)', openbao: 'OpenBao', aws: 'AWS Private CA', digicert: 'DigiCert', sectigo: 'Sectigo' };
export const ALLOCATION_SOURCES = ['windows', 'file', 'endpoint', 'tlsscan', 'kubernetes', 'azure', 'luna', 'renewal', 'awscloud', 'gcpcloud'];

// Certificates Windows and Intune issue and renew by themselves (device registration, MDM enrollment, Azure AD P2P).
// Their keys may sit in the TPM, but nobody requests or renews them by hand, so the dashboard hides them by default.
const PLATFORM_ISSUERS = /MS-Organization-(Access|P2P-Access)|Microsoft Intune MDM Device CA|Microsoft Intune Root Certification Authority/i;
const GUID_CN = /^CN=\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i;
export function isPlatformCertificate(cert) {
  if (PLATFORM_ISSUERS.test(cert.issuer || '')) return true;
  // Self-signed certificates named by a bare GUID (Windows components make these for themselves).
  return Boolean(cert.subject) && cert.subject === cert.issuer && GUID_CN.test(cert.subject);
}

export function providerOf(cert) {
  // Public CAs are named from the issuer DN (Let's Encrypt intermediates carry O=Let's Encrypt), not from the CT source.
  // Staging certificates are test issuances (untrusted "(STAGING)" issuers): label them so they don't count as real ones.
  if (/\(STAGING\)/i.test(cert.issuer || '')) return "Let's Encrypt (staging)";
  if (/O=Let's Encrypt/i.test(cert.issuer || '')) return "Let's Encrypt";
  // Certificates AWS Certificate Manager and Google issue (public ACM certificates, Google-managed certificates).
  if (/(^|, )O=Amazon(, |$)/.test(cert.issuer || '')) return 'Amazon (ACM)';
  if (/O=Google Trust Services/i.test(cert.issuer || '')) return 'Google Trust Services';
  const issuerSrc = cert.observations.map(o => o.collector).find(c => c in ISSUER_SOURCES);
  return issuerSrc ? ISSUER_SOURCES[issuerSrc] : null;
}
const DAY = 24 * 60 * 60 * 1000;

// ---- Expiry ----
// Bands an operator acts on: renew this week, this month, plan within 60 / 90 days. Revoked certificates are not
// expiring work, they are already dead. A certificate that has a newer replacement (same name, same provider, issued
// later, expires later) is "Replaced": its expiry is expected and needs no action.
export const EXPIRY_BANDS = ['Expired', '7 days', '30 days', '60 days', '90 days', 'Later'];
export function expiryBand(days) {
  if (days < 0) return 'Expired';
  if (days <= 7) return '7 days';
  if (days <= 30) return '30 days';
  if (days <= 60) return '60 days';
  if (days <= 90) return '90 days';
  return 'Later';
}
// bad = act now, warn = act this month, info = plan, ok = nothing to do.
// An expired leaf certificate that no collector finds installed anywhere is history (an old CA record, an old CT
// entry, a lab certificate nobody deployed): nothing breaks when it expires, so it is not work. Expired AND still
// installed is an outage, and an expired CA certificate always matters.
export function isExpiredHistory(cert) {
  return cert.expiryBand === 'Expired' && !cert.isCA && !(cert.allocations || []).length;
}
export function expiryGrade(cert) {
  if (cert.status === 'Revoked' || cert.replacedBy || isExpiredHistory(cert)) return 'ok';
  return { Expired: 'bad', '7 days': 'bad', '30 days': 'warn', '60 days': 'info', '90 days': 'info', Later: 'ok' }[cert.expiryBand] || 'ok';
}
// Who renews it. Windows and Intune renew their own device certificates; Let's Encrypt certificates seen in the
// Posh-ACME folder renew through ACME. Everything else needs a person (an r360 change request).
export function renewalOf(cert) {
  if (cert.platform) return 'Windows (automatic)';
  if (/^Let's Encrypt/.test(cert.provider || '') && cert.observations.some(o => o.collector === 'file')) return 'ACME (Posh-ACME)';
  if (/^Let's Encrypt/.test(cert.provider || '')) return 'ACME';
  if (cert.provider === 'Amazon (ACM)' && cert.observations.some(o => o.collector === 'awscloud')) return 'ACM (automatic)';
  if (cert.provider === 'Google Trust Services' && cert.observations.some(o => o.collector === 'gcpcloud')) return 'Google-managed (automatic)';
  return 'Manual';
}
// ---- Shadow certificates ----
// A live public certificate for one of your domains that c360 cannot account for: the CT logs show it, but no
// collector finds it installed and no key collector holds its private key, or a CA you don't use issued it.
// Either someone outside your process got a certificate (shadow IT, a forgotten service, a mis-issuance), or c360
// is missing a collector for where it lives.
export function shadowReasons(cert, expectedIssuers = []) {
  if (!cert.sources.includes('ct') || cert.isCA || cert.status === 'Revoked' || cert.replacedBy || cert.daysRemaining < 0) return [];
  const reasons = [];
  if (!cert.allocations.length && !cert.keyId) reasons.push('Not installed anywhere c360 looks, and no key c360 knows');
  const issuer = `${cert.issuer || ''} ${cert.issuerCommonName || ''}`.toLowerCase();
  if (expectedIssuers.length && !/\(staging\)/i.test(issuer) && !expectedIssuers.some(x => issuer.includes(String(x).toLowerCase())))
    reasons.push(`Issued by ${cert.issuerCommonName || cert.issuer || 'an unknown CA'}, not one of your expected public CAs (${expectedIssuers.join(', ')})`);
  return reasons;
}
const nameKey = c => (c.commonName || c.subject || '').toLowerCase();
// Marks each certificate that a newer, non-revoked certificate with the same name from the same issuer replaces.
export function markReplacements(certificates) {
  const groups = new Map();
  for (const c of certificates) {
    if (c.isCA || !nameKey(c)) continue;
    const k = `${nameKey(c)}|${(c.provider || c.issuerCommonName || '').toLowerCase()}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(c);
  }
  for (const list of groups.values()) {
    if (list.length < 2) continue;
    for (const c of list) {
      const newer = list.filter(o => o !== c && o.status !== 'Revoked' && Date.parse(o.notAfter) > Date.parse(c.notAfter)
        && (!o.notBefore || !c.notBefore || Date.parse(o.notBefore) >= Date.parse(c.notBefore)));
      newer.sort((a, b) => Date.parse(b.notAfter) - Date.parse(a.notAfter));
      c.replacedBy = newer.length ? newer[0].id : null;
    }
  }
}

const sha256 = buf => createHash('sha256').update(buf).digest('hex');
const sha1 = buf => createHash('sha1').update(buf).digest('hex');
const hex = s => (s ? String(s).replace(/[^0-9a-f]/gi, '').toLowerCase() : null);
const firstRdn = (dn, name) => {
  if (!dn) return null;
  const m = String(dn).match(new RegExp(`(?:^|[\\n,]\\s*)${name}=([^\\n,]+)`));
  return m ? m[1].trim() : null;
};

// A ServiceNow request from the servicenow collector: known string fields only, bounded, link only to service-now.com.
const REQUEST_FIELDS = { number: 40, state: 60, priority: 60, openedAt: 40, openedBy: 200, shortDescription: 400, ca: 400, serialNumber: 200, reasonCode: 100, justification: 2000 };
export function cleanRequest(r) {
  if (!r || typeof r !== 'object' || !/^[0-9a-f]{32}$/.test(String(r.sysId || ''))) return null;
  const out = { sysId: r.sysId };
  for (const [f, n] of Object.entries(REQUEST_FIELDS)) out[f] = String(r[f] ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
  out.link = /^https:\/\/[a-z0-9-]+\.service-now\.com\/sc_req_item\.do\?sys_id=[0-9a-f]{32}$/.test(String(r.link || '')) ? r.link : null;
  return out;
}

export function validateEnvelope(e) {
  const problems = [];
  if (!e || typeof e !== 'object') return ['not an object'];
  if (e.schema !== ENVELOPE_SCHEMA) problems.push(`schema must be ${ENVELOPE_SCHEMA}`);
  for (const f of ['collector', 'host', 'collectedAt']) if (!e[f]) problems.push(`missing ${f}`);
  if (e.collectedAt && Number.isNaN(Date.parse(e.collectedAt))) problems.push('collectedAt is not a date');
  for (const f of ['certificates', 'keys', 'requests', 'credentials', 'secrets']) if (e[f] !== undefined && !Array.isArray(e[f])) problems.push(`${f} must be an array`);
  if (e.adcs !== undefined && (e.adcs === null || typeof e.adcs !== 'object' || Array.isArray(e.adcs))) problems.push('adcs must be an object');
  if (e.scope !== undefined && (typeof e.scope !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(e.scope))) problems.push('scope must be a short name');
  return problems;
}

// One certificate from either raw DER (preferred) or fields a source already parsed (pki-lab inventory, CT logs).
export function parseCertificate(input) {
  if (input.der) {
    const der = Buffer.from(input.der, 'base64');
    const x = new X509Certificate(der);
    const spki = x.publicKey.export({ type: 'spki', format: 'der' });
    const details = x.publicKey.asymmetricKeyDetails || {};
    const dns = (x.subjectAltName || '').split(',').map(s => s.trim()).filter(s => s.startsWith('DNS:')).map(s => s.slice(4));
    return {
      sha256: sha256(der), sha1: sha1(der), spkiSha256: sha256(spki),
      subject: x.subject.replace(/\n/g, ', '), commonName: firstRdn(x.subject, 'CN'),
      issuer: x.issuer.replace(/\n/g, ', '), issuerCommonName: firstRdn(x.issuer, 'CN'),
      serial: x.serialNumber.toLowerCase(), notBefore: new Date(x.validFrom).toISOString(), notAfter: new Date(x.validTo).toISOString(),
      dnsNames: dns, isCA: Boolean(x.ca), selfSigned: x.subject === x.issuer,
      keyAlgorithm: keyAlgorithmName(x.publicKey.asymmetricKeyType, details),
      signatureHash: signatureHashOf(der),
      der: input.der
    };
  }
  const p = input.parsed || {};
  const notAfter = p.notAfter ? new Date(p.notAfter) : null;
  if (!notAfter || Number.isNaN(notAfter.getTime())) throw new Error('certificate needs der, or parsed.notAfter');
  if (!p.sha256 && !p.sha1) throw new Error('parsed certificate needs sha256 or sha1');
  return {
    sha256: hex(p.sha256), sha1: hex(p.sha1), spkiSha256: hex(p.spkiSha256),
    subject: p.subject || null, commonName: p.commonName || firstRdn(p.subject, 'CN') || (p.dnsNames || [])[0] || null,
    issuer: p.issuer || null, issuerCommonName: p.issuerCommonName || firstRdn(p.issuer, 'CN'),
    serial: hex(p.serial), notBefore: p.notBefore ? new Date(p.notBefore).toISOString() : null, notAfter: notAfter.toISOString(),
    dnsNames: Array.isArray(p.dnsNames) ? p.dnsNames : String(p.dnsNames || '').split(/[;,]/).map(s => s.trim()).filter(Boolean),
    isCA: Boolean(p.isCA), selfSigned: p.subject && p.subject === p.issuer,
    keyAlgorithm: p.keyAlgorithm || null, signatureHash: p.signatureHash || null, der: null
  };
}

function keyAlgorithmName(type, d) {
  if (type === 'rsa' || type === 'rsa-pss') return `RSA ${d.modulusLength || ''}`.trim();
  if (type === 'ec') return { prime256v1: 'EC P-256', secp384r1: 'EC P-384', secp521r1: 'EC P-521' }[d.namedCurve] || `EC ${d.namedCurve || ''}`.trim();
  return type ? type.toUpperCase() : null;
}

export function certificateStatus(cert, now = new Date()) {
  if (cert.observations.some(o => o.status === 'Revoked')) return 'Revoked';
  const days = Math.floor((Date.parse(cert.notAfter) - now.getTime()) / DAY);
  if (days < 0) return 'Expired';
  if (days <= EXPIRING_DAYS) return 'Expiring';
  return 'Valid';
}

// Keep only the newest envelope per collector+host, so a re-run replaces the previous snapshot.
export function latestEnvelopes(envelopes) {
  const best = new Map();
  for (const e of envelopes) {
    // scope: one collector run among several on the same host (the AD CS audit writes one envelope per CA VM)
    const k = `${e.collector}|${String(e.host).toUpperCase()}|${String(e.scope || '').toUpperCase()}`;
    const cur = best.get(k);
    if (!cur || Date.parse(e.collectedAt) > Date.parse(cur.collectedAt)) best.set(k, e);
  }
  return [...best.values()].sort((a, b) => a.collector.localeCompare(b.collector) || a.host.localeCompare(b.host));
}

export function buildInventory(allEnvelopes, now = new Date(), { expectedIssuers = [], site = {} } = {}) {
  const envelopes = latestEnvelopes(allEnvelopes);
  const certs = new Map();       // id -> cert
  const certIndex = new Map();   // 'sha256:..' / 'sha1:..' -> id
  const keys = new Map();
  const keyIndex = new Map();    // 'spki:..' / 'hint:..' -> id
  const collectors = [];

  const findCert = c => certIndex.get(`sha256:${c.sha256}`) || certIndex.get(`sha1:${c.sha1}`);
  const indexCert = (id, c) => { if (c.sha256) certIndex.set(`sha256:${c.sha256}`, id); if (c.sha1) certIndex.set(`sha1:${c.sha1}`, id); };

  const requests = [];
  const credentials = new Map();  // Entra app credentials (entra collector), keyed by the f360 upsert id
  const hostSecrets = new Map();  // secret names + locations (secrets and keyvault collectors), never values
  const adcsRuns = new Map();      // AD CS hardening audit (adcsaudit collector): the newest run per CA server wins (a forest can hold several CAs)
  for (const e of envelopes) {
    if (e.adcs) {
      const data = cleanAdcs(e.adcs);
      const key = `${data?.forest?.name || ''}|${data?.collectedFrom || e.scope || ''}`.toLowerCase();
      const prev = adcsRuns.get(key);
      if (data && (!prev || Date.parse(e.collectedAt) > Date.parse(prev.collectedAt))) adcsRuns.set(key, { data, collectedAt: e.collectedAt, host: e.host });
    }
    const seen = { collector: e.collector, host: e.host, collectedAt: e.collectedAt };
    if (Array.isArray(e.requests)) requests.push(...e.requests.map(cleanRequest).filter(Boolean));
    for (const c of Array.isArray(e.credentials) ? e.credentials : []) {
      const clean = cleanCredential(c);
      if (clean) credentials.set(clean.id, { ...credentialNow(clean, now), sample: e.sample === true, host: e.host });
    }
    for (const s of Array.isArray(e.secrets) ? e.secrets : []) {
      const clean = cleanSecret(s, e.host);
      if (clean) hostSecrets.set(clean.id, { ...clean, collector: e.collector });
    }
    const errors = [...(e.errors || [])];
    let certCount = 0, keyCount = 0;

    for (const k of e.keys || []) {
      const spki = hex(k.spkiSha256) || (k.spki ? sha256(Buffer.from(k.spki, 'base64')) : null);
      const hint = k.store && k.label ? `${k.store}|${k.label}`.toLowerCase() : null;
      let id = (spki && keyIndex.get(`spki:${spki}`)) || (hint && keyIndex.get(`hint:${hint}`));
      if (!id) {
        id = spki ? `spki:${spki}` : `hint:${hint || `${e.collector}:${keys.size}`}`;
        keys.set(id, { id, spkiSha256: spki, label: k.label || null, algorithm: k.algorithm || null, protection: k.protection || 'unknown',
          store: k.store || null, extractable: k.extractable ?? null, attributes: k.attributes || {}, objects: k.objects || {},
          observations: [], certificateIds: [] });
      }
      const key = keys.get(id);
      if (spki) { key.spkiSha256 = spki; keyIndex.set(`spki:${spki}`, id); }
      if (hint) keyIndex.set(`hint:${hint}`, id);
      if (key.extractable === null && k.extractable !== undefined) key.extractable = k.extractable;
      key.observations.push({ ...seen, location: k.location || k.store || null });
      keyCount++;
    }

    for (const raw of e.certificates || []) {
      let c;
      try { c = parseCertificate(raw); } catch (err) { errors.push(`certificate at ${raw.location || '?'}: ${err.message}`); continue; }
      let id = findCert(c);
      if (!id) { id = c.sha256 ? `sha256:${c.sha256}` : `sha1:${c.sha1}`; certs.set(id, { id, ...c, observations: [], keyHints: [] }); }
      const cert = certs.get(id);
      // DER is the ground truth: its fields replace anything a source pre-parsed. Otherwise only fill gaps.
      for (const [f, v] of Object.entries(c)) if (v !== null && v !== undefined && (c.der || cert[f] === null || cert[f] === undefined)) cert[f] = v;
      indexCert(id, cert);
      if (raw.keyHint) cert.keyHints.push(String(raw.keyHint).toLowerCase());
      cert.observations.push({ ...seen, location: raw.location || null, status: raw.status || null, target: raw.target ? String(raw.target).slice(0, 255) : null });
      certCount++;
    }
    collectors.push({ ...seen, certificates: certCount, keys: keyCount, errors, ...(Array.isArray(e.requests) ? { requests: e.requests.length } : {}),
      ...(Array.isArray(e.credentials) ? { credentials: e.credentials.length, sample: e.sample === true } : {}),
      ...(Array.isArray(e.secrets) ? { secrets: e.secrets.length } : {}),
      ...(e.adcs && typeof e.adcs === 'object' ? { templates: Array.isArray(e.adcs.templates) ? e.adcs.templates.length : 0 } : {}),
      ...(e.vendor && typeof e.vendor === 'object' ? { liveTested: e.vendor.liveTested === true } : {}),
      ...(e.scope ? { scope: e.scope } : {}) });
  }

  // Link certificates to keys. Pass 1: SPKI (proof). Pass 2: a collector's keyHint, but never against a key whose
  // public key is already known to differ (a hinted folder may also hold certificates for other keys).
  for (const cert of certs.values()) cert.keyId = (cert.spkiSha256 && keyIndex.get(`spki:${cert.spkiSha256}`)) || null;
  for (const cert of certs.values()) {
    if (cert.keyId) continue;
    cert.keyId = cert.keyHints.map(h => keyIndex.get(`hint:${h}`)).filter(Boolean)
      .find(id => !keys.get(id).spkiSha256 || !cert.spkiSha256 || keys.get(id).spkiSha256 === cert.spkiSha256) || null;
    if (cert.keyId && cert.spkiSha256 && !keys.get(cert.keyId).spkiSha256) {
      keys.get(cert.keyId).spkiSha256 = cert.spkiSha256;
      keyIndex.set(`spki:${cert.spkiSha256}`, cert.keyId);
    }
  }
  for (const cert of certs.values()) {
    const keyId = cert.keyId;
    if (keyId) {
      const key = keys.get(keyId);
      key.certificateIds.push(cert.id);
      if (!key.algorithm || /^(RSA|EC)$/.test(key.algorithm)) key.algorithm = cert.keyAlgorithm || key.algorithm;
    }
    cert.status = certificateStatus(cert, now);
    cert.daysRemaining = Math.floor((Date.parse(cert.notAfter) - now.getTime()) / DAY);
    cert.sources = [...new Set(cert.observations.map(o => o.collector))].sort();
    cert.keyProtection = keyId ? keys.get(keyId).protection : null;
    cert.provider = providerOf(cert);
    cert.issued = Boolean(cert.provider);
    // An allocation is one distinct place (collector + computer + location). Two or more places = shared certificate.
    const places = new Map();
    // A TLS sweep observation names the server it reached (target "ip:port"); that server, not the scanning PC, is where it is installed.
    for (const o of cert.observations.filter(o => ALLOCATION_SOURCES.includes(o.collector))) places.set(`${o.collector}|${o.target || o.host}|${o.location}`, o);
    cert.allocations = [...places.values()].map(o => ({ collector: o.collector, host: o.target ? o.target.replace(/:\d+$/, '') : o.host, location: o.location }));
    cert.shared = cert.allocations.length > 1;
    cert.platform = isPlatformCertificate(cert);
    cert.expiryBand = expiryBand(cert.daysRemaining);
    cert.renewal = renewalOf(cert);
    cert.replacedBy = null;
    delete cert.keyHints;
  }
  markReplacements([...certs.values()]);
  for (const cert of certs.values()) { cert.expiredHistory = isExpiredHistory(cert); cert.expiryGrade = expiryGrade(cert); }
  for (const cert of certs.values()) cert.shadow = shadowReasons(cert, expectedIssuers);
  for (const key of keys.values()) key.sources = [...new Set(key.observations.map(o => o.collector))].sort();

  const certificates = [...certs.values()].sort((a, b) => Date.parse(a.notAfter) - Date.parse(b.notAfter));
  const keyList = [...keys.values()].sort((a, b) => (a.label || a.id).localeCompare(b.label || b.id));
  // Entra credentials: expired first, then soonest expiry (same order as the f360 export).
  const order = { expired: 0, expiring: 1, ok: 2, unknown: 3 };
  const entraCredentials = [...credentials.values()].sort((a, b) => order[a.status] - order[b.status]
    || (a.expiresAt || '9').localeCompare(b.expiresAt || '9') || a.id.localeCompare(b.id));
  const secrets = secretRows([...hostSecrets.values()], entraCredentials, now, EXPIRING_DAYS, site);
  const adcsAudit = auditAdcsForests([...adcsRuns.values()], now);
  const summary = { ...summarize(certificates, keyList), entra: summarizeCredentials(entraCredentials), secrets: summarizeSecrets(secrets), adcs: adcsAudit?.summary || null };
  return applyPosture({ generatedAt: now.toISOString(), summary, certificates, keys: keyList, collectors, requests, entraCredentials, secrets, adcs: adcsAudit }, now);
}

function countBy(list, f) {
  const out = {};
  for (const x of list) for (const v of [].concat(f(x))) out[v] = (out[v] || 0) + 1;
  return out;
}

export function expiryWork(certificates) {
  return certificates.filter(c => !c.platform && c.status !== 'Revoked' && !c.replacedBy && !c.expiredHistory);
}

export function summarize(certificates, keys) {
  const leaf = certificates.filter(c => !c.isCA);
  return {
    certificates: certificates.length,
    byStatus: countBy(certificates, c => c.status),
    bySource: countBy(certificates, c => c.sources),
    leafExpiringOrExpired: leaf.filter(c => c.status === 'Expiring' || c.status === 'Expired').length,
    keys: keys.length,
    keysByProtection: countBy(keys, k => k.protection),
    keysWithoutCertificate: keys.filter(k => k.certificateIds.length === 0).length,
    keysWithManyCertificates: keys.filter(k => k.certificateIds.length > 1).length,
    certificatesWithKnownKey: certificates.filter(c => c.keyId).length,
    issued: certificates.filter(c => c.issued).length,
    byProvider: countBy(certificates.filter(c => c.provider), c => c.provider),
    allocated: certificates.filter(c => c.allocations.length).length,
    shared: certificates.filter(c => c.shared).length,
    hsmKeys: keys.filter(k => k.protection === 'hsm').length,
    // Expiry work: not revoked, not replaced by a newer one, not renewed by Windows itself, not expired history
    // (expired and installed nowhere). CA certificates are included.
    expiryWork: countBy(expiryWork(certificates), c => c.expiryBand),
    shadow: certificates.filter(c => c.shadow?.length).length,
    tlsEndpoints: new Set(certificates.flatMap(c => c.observations.filter(o => o.collector === 'tlsscan').map(o => o.target))).size,
    expiredHistory: certificates.filter(c => c.expiredHistory && c.status !== 'Revoked' && !c.replacedBy).length,
    manualRenewals: expiryWork(certificates).filter(c => c.renewal === 'Manual' && c.daysRemaining >= 0).length
  };
}
