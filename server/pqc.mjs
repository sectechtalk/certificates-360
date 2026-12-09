// PQC readiness: scores c360's certificate providers and TLS services against the NSA advisory "Immediate Actions to
// Push Toward Post-Quantum" (PP-26-4956, December 2026) and CNSA 2.0 / CNSA 1.0 (CNSS Policy 15).
//
// Three parts, all read-only:
//   1. Provider catalog: what each provider c360 knows can ISSUE (or hold) today, classical and post-quantum, from the
//      vendor's own documentation (each entry carries its source and the date it was checked).
//   2. Live TLS check (server/tlsprobe.mjs) of each provider's endpoint and of every TLS service the sweep found:
//      protocol versions, cipher suites and key exchange groups, including ML-KEM hybrids.
//   3. What the inventory shows each provider actually issued: certificates by CNSA class, CA keys against the NSA
//      root size rule (RSA 3072 or P-384).
// The result of the last live check is kept in <tests>/pqc-scan.json; nothing else is written.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { probeEndpoint, GROUPS, SUITES12 } from './tlsprobe.mjs';
import { keyVaultNames } from './keyvault.mjs';
import { awsRegions } from './aws.mjs';
import { gcpSettings } from './gcp.mjs';
import { digicertSettings } from './digicert.mjs';
import { sectigoSettings } from './sectigo.mjs';

export const ADVISORY = {
  id: 'PP-26-4956', title: 'Immediate Actions to Push Toward Post-Quantum', published: '2026-12-01',
  url: 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF'
};
// The six NSA actions, in the advisory's order, and where c360 helps with each.
export const NSA_ACTIONS = [
  { n: 1, title: 'Inventory where cryptography is used', c360: 'Inventory pages and this page: every certificate and key with its algorithm, every TLS service the sweep finds.' },
  { n: 2, title: 'Move TLS services to TLS 1.3 with approved crypto profiles', c360: 'TLS services and provider endpoints below: versions, cipher suites, ML-KEM key exchange, weak curves and DH groups.' },
  { n: 3, title: 'Stand up PQC certificate authorities and roots of trust', c360: 'Providers: which can issue ML-DSA today; CA keys checked against RSA 3072 / P-384.' },
  { n: 4, title: 'Replace or reconfigure certificates, PKI and code signing', c360: 'Certificates by CNSA class per provider; Posture and Expiry for owners and renewal dates.' },
  { n: 5, title: 'Update software and firmware to enable PQC', c360: 'Provider notes name the version that brings PQC (Windows Server update, Luna firmware, cloud service).' },
  { n: 6, title: 'Triage what cannot be upgraded and detect weak cryptography in use', c360: 'Endpoints graded Legacy or Classical are the mitigation list; rerun the check to confirm fixes.' }
];

// US federal deadlines for post-quantum (Executive Order 14412) for high-value and high-impact systems. Richard Hicks
// (2026-12-04) and the NSA advisory read these as the real limits now, with NIST's 2030 / 2035 dates as outer bounds.
export const DEADLINES = [
  { date: '2030-12-31', what: 'Key establishment on post-quantum algorithms (TLS, VPN and other key exchange: ML-KEM)', source: 'Executive Order 14412' },
  { date: '2031-12-31', what: 'Digital signatures on post-quantum algorithms (certificates, code and firmware signing: ML-DSA, LMS/XMSS)', source: 'Executive Order 14412' }
];
// 256-bit elliptic curves: on 2026-12-02 ONCD, NSA and CISA said AI-assisted research found weaknesses in some
// cryptography in use, without naming it. Until they do, c360 grades classical-only 256-bit curves (P-256, X25519,
// Ed25519) as Warn, not Info. ML-KEM hybrids keep their grade: ML-KEM still looks sound.
export const CURVE_256_NOTE = 'Treated as at risk since the 2026-12-02 ONCD/NSA/CISA statement on newly found weaknesses (algorithms not named).';
const is256 = alg => /P-?256|PRIME256|SECP256R1|X25519|ED25519/i.test(String(alg || ''));

// ---- Algorithm classes ----
// cnsa2: CNSA 2.0 (ML-DSA-87, ML-KEM-1024, LMS/XMSS). pqc: post-quantum but not the CNSA 2.0 parameter set.
// cnsa1: CNSA 1.0, the NSA's interim (RSA >= 3072, P-384, P-521). legacy: quantum-vulnerable and below CNSA 1.0.
export const CLASS_LABEL = { cnsa2: 'CNSA 2.0', pqc: 'Post-quantum (not CNSA 2.0 set)', cnsa1: 'CNSA 1.0 (interim)', legacy: 'Below CNSA 1.0', unknown: 'Unknown' };
export function classifyAlgorithm(alg) {
  const a = String(alg || '').toUpperCase().replace(/_/g, '-');
  if (!a) return 'unknown';
  if (/ML-?DSA-?87|ML-?KEM-?1024|\bLMS\b|XMSS/.test(a)) return 'cnsa2';
  if (/ML-?DSA|ML-?KEM|SLH-?DSA|DILITHIUM|KYBER|FALCON|FN-?DSA/.test(a)) return 'pqc';
  const rsa = a.match(/^RSA\D*(\d+)/);
  if (rsa) return Number(rsa[1]) >= 3072 ? 'cnsa1' : 'legacy';
  if (/P-?384|SECP384|P-?521|SECP521/.test(a)) return 'cnsa1';
  if (/^EC|ECDSA|ED25519|ED448|DSA|P-?256|PRIME256/.test(a)) return 'legacy';
  return 'unknown';
}
const CLASS_RANK = { cnsa2: 4, pqc: 3, cnsa1: 2, legacy: 1, unknown: 0 };

// ---- Provider catalog (checked 2026-12-03 against the vendor pages in `source`) ----
const RSA = sizes => sizes.map(s => `RSA ${s}`);
export const CATALOG_CHECKED = '2026-12-03';
export const CATALOG = {
  adcs: {
    kind: 'Private CA (Windows)', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384', 'EC P-521'],
    pqc: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], pqcStatus: 'available',
    pqcNote: 'ML-DSA (pure, signatures only) on Windows Server 2025 with the 2026-05 security update (KB5087539) or later, CNG key storage provider. Only a NEW CA install: no in-place migration of an existing CA. Templates must be signature-only; NDES enrollment is not available. Clients need Windows 11 24H2/25H2 with KB5067036.',
    source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
  },
  letsencrypt: {
    kind: 'Public CA (ACME)', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384'], pqc: [], pqcStatus: 'roadmap',
    pqcNote: 'No post-quantum certificates yet. Plan: Merkle Tree Certificates in staging late 2026, production in 2027 (June 2026 post). Best today for NSA: RSA 3072/4096 or P-384 keys (Posh-ACME -KeyLength 4096 or ec-384).',
    source: 'https://letsencrypt.org/2026/06/03/pq-certs', endpoints: [{ host: 'acme-v02.api.letsencrypt.org', port: 443, label: 'ACME API' }]
  },
  luna: {
    kind: 'HSM (Luna Cloud HSM)', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384', 'EC P-521'],
    pqc: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'], pqcStatus: 'check',
    pqcNote: 'Luna HSM firmware 7.9 adds ML-KEM (FIPS 203) and ML-DSA (FIPS 204). Thales does not say when Luna Cloud HSM (DPoD) partitions get it: check the partition firmware in the DPoD console (7.9 or later = PQC).',
    source: 'https://cpl.thalesgroup.com/blog/encryption/luna-hsm-pqc-quantum-safe-encryption'
  },
  keyvault: {
    kind: 'Cloud key and certificate store', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384', 'EC P-521'], pqc: [], pqcStatus: 'none',
    pqcNote: 'Key Vault lists no ML-DSA or ML-KEM key or certificate type. Microsoft\'s PQC so far is in Windows (CNG/SymCrypt) and AD CS. Best today: RSA 3072/4096 or EC P-384 certificate policies.',
    source: 'https://learn.microsoft.com/azure/key-vault/keys/about-keys'
  },
  aws: {
    kind: 'Cloud CA (ACM / AWS Private CA)', classical: ['RSA 2048', 'EC P-256', 'EC P-384'], pqc: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], pqcStatus: 'paid',
    pqcNote: 'ACM public certificates: RSA 2048, EC P-256, EC P-384 (no PQC). AWS Private CA issues ML-DSA CA and end-entity certificates (November 2025), but Private CA is a paid service. AWS KMS, ACM and Secrets Manager endpoints accept hybrid ML-KEM (X25519MLKEM768).',
    source: 'https://aws.amazon.com/about-aws/whats-new/2025/11/aws-private-ca-post-quantum-digital-certificates'
  },
  gcp: {
    kind: 'Cloud CA and KMS', classical: ['RSA 2048', 'EC P-256'], pqc: ['ML-DSA (Cloud KMS keys)', 'SLH-DSA (Cloud KMS keys)', 'ML-KEM (Cloud KMS keys)'], pqcStatus: 'keys-only',
    pqcNote: 'Google-managed certificates: RSA 2048 or EC P-256. Cloud KMS has ML-DSA, SLH-DSA and ML-KEM keys (GA), but Certificate Authority Service PQC certificates are on the roadmap for 2027. *.googleapis.com accepts hybrid ML-KEM.',
    source: 'https://cloud.google.com/blog/products/identity-security/pqc-in-plaintext-google-clouds-post-quantum-cryptography-roadmap',
    endpoints: [{ host: 'certificatemanager.googleapis.com', port: 443, label: 'Certificate Manager API' }, { host: 'cloudkms.googleapis.com', port: 443, label: 'Cloud KMS API' }]
  },
  digicert: {
    kind: 'Public and private CA', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384'],
    pqc: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-1024', 'SLH-DSA'], pqcStatus: 'private-only',
    pqcNote: 'DigiCert Private CA (DigiCert ONE) issues ML-DSA-44/65/87, ML-KEM and SLH-DSA. CertCentral does not issue public certificates with these algorithms.',
    source: 'https://docs.digicert.com/en/platform-overview/digicert-solutions-for-post-quantum-computing.html',
    endpoints: [{ host: 'www.digicert.com', port: 443, label: 'CertCentral API' }]
  },
  sectigo: {
    kind: 'Public and private CA', classical: [...RSA([2048, 3072, 4096]), 'EC P-256', 'EC P-384'], pqc: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], pqcStatus: 'private-only',
    pqcNote: 'Sectigo Certificate Manager "Private PQC" (April 2026): ML-DSA-44/65/87 private certificates for testing, on request for Private CA customers. Public TLS stays RSA/ECDSA.',
    source: 'https://www.sectigo.com/resource-library/private-pqc-in-sectigo-certificate-manager',
    endpoints: [{ host: 'cert-manager.com', port: 443, label: 'SCM API' }]
  }
};
const PQC_STATUS_LABEL = { available: 'Available (needs a new CA)', roadmap: 'Not yet (roadmap)', check: 'Check firmware', none: 'None announced', paid: 'Paid service only', 'keys-only': 'Keys only, no certificates yet', 'private-only': 'Private CA only' };

// The Luna DPoD service name from the client's Chrystoki.conf (host name only; nothing else is read out of it).
export function lunaServer(env = process.env, read = f => readFileSync(f, 'utf8')) {
  if (env.C360_LUNA_SERVER) return String(env.C360_LUNA_SERVER).trim();
  const dir = env.C360_LUNA_CLIENT;
  if (!dir) return null;
  try {
    const m = read(path.join(dir, 'Chrystoki.conf')).match(/ServerName\w*\s*=\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    return m ? m[1] : null;
  } catch { return null; }
}

const certsOf = (inv, test) => (inv.certificates || []).filter(c => !c.platform && c.status !== 'Revoked' && !c.replacedBy && !c.expiredHistory && test(c));
function byClass(certs) {
  const out = { cnsa2: 0, pqc: 0, cnsa1: 0, legacy: 0, unknown: 0 };
  for (const c of certs) out[classifyAlgorithm(c.keyAlgorithm)]++;
  return out;
}
const algCounts = list => Object.entries(list.reduce((o, a) => ((o[a || 'unknown'] = (o[a || 'unknown'] || 0) + 1), o), {})).sort((a, b) => b[1] - a[1]).map(([alg, n]) => ({ alg, n, cls: classifyAlgorithm(alg) }));

// Which providers this c360 has, with the endpoints to check. Built from the inventory and the environment only.
export function configuredProviders(inv, env = process.env, { luna = lunaServer(env) } = {}) {
  const rows = [];
  const add = (id, name, extra) => rows.push({ id, name, ...CATALOG[id], pqcStatusLabel: PQC_STATUS_LABEL[CATALOG[id].pqcStatus], endpoints: [...(CATALOG[id].endpoints || [])], ...extra });
  const collectors = new Set((inv.collectors || []).map(c => c.collector));
  // AD CS: one row per forest the AD CS audit reads, with its CA hierarchy keys.
  const forests = inv.adcs?.health?.forests || [];
  for (const f of forests) {
    const fn = String(f.forest || '').toLowerCase();
    const cas = (inv.adcs.cas || []).filter(c => forests.length === 1 || (fn && String(c.domain || c.dnsHostName || '').toLowerCase().endsWith(fn)));
    const hierarchy = (f.hierarchy || []).map(n => ({ name: n.name, role: n.role, offline: Boolean(n.offline), alg: `${n.keyAlgorithm || ''}${n.keySize ? ` ${n.keySize}` : ''}`.trim(), signature: n.signatureAlgorithm || null }));
    const shared = forests.filter(x => x.forest === f.forest).length > 1;
    add('adcs', shared && f.ca ? `AD CS: ${f.forest} (${f.ca})` : `AD CS: ${f.forest}`, {
      key: shared && f.ca ? `adcs:${f.forest}:${f.ca}` : `adcs:${f.forest}`, inUse: true, caKeys: hierarchy,
      endpoints: cas.filter(c => c.dnsHostName).map(c => ({ host: c.dnsHostName, port: 443, label: `${c.name} web enrollment` })),
      issued: certsOf(inv, c => c.provider === 'AD CS' && (forests.length === 1 || hierarchy.some(n => n.name && n.name === c.issuerCommonName)))
    });
  }
  if (!forests.length && certsOf(inv, c => c.provider === 'AD CS').length) add('adcs', 'AD CS', { key: 'adcs', inUse: true, caKeys: [], issued: certsOf(inv, c => c.provider === 'AD CS') });
  const le = certsOf(inv, c => /^Let's Encrypt$/.test(c.provider || ''));
  if (le.length || collectors.has('ct')) add('letsencrypt', "Let's Encrypt", { key: 'letsencrypt', inUse: le.length > 0, issued: le });
  const lunaKeys = (inv.keys || []).filter(k => /^luna:/i.test(k.store || ''));
  if (lunaKeys.length || collectors.has('luna')) {
    add('luna', 'Thales Luna Cloud HSM', { key: 'luna', inUse: true, heldKeys: algCounts(lunaKeys.map(k => k.algorithm)), issued: [],
      endpoints: luna ? [{ host: luna, port: 443, label: 'DPoD service' }] : [], endpointNote: luna ? null : 'Set C360_LUNA_SERVER (the DPoD service host name from Chrystoki.conf) to check its TLS.' });
  }
  const vaults = keyVaultNames(env);
  if (vaults.length || collectors.has('keyvault')) {
    add('keyvault', 'Azure Key Vault', { key: 'keyvault', inUse: true, issued: certsOf(inv, c => (c.sources || []).includes('keyvault')),
      endpoints: vaults.map(v => ({ host: `${v}.vault.azure.net`, port: 443, label: v })) });
  }
  const regions = awsRegions(env);
  if (regions.length || collectors.has('awscloud')) {
    add('aws', 'AWS (ACM)', { key: 'aws', inUse: true, issued: certsOf(inv, c => c.provider === 'Amazon (ACM)' || c.provider === 'AWS Private CA'),
      endpoints: (regions.length ? regions : ['us-east-1']).map(r => ({ host: `acm.${r}.amazonaws.com`, port: 443, label: `ACM ${r}` })) });
  }
  if (gcpSettings(env).mode !== 'off' || collectors.has('gcpcloud')) {
    add('gcp', 'Google Cloud', { key: 'gcp', inUse: true, issued: certsOf(inv, c => c.provider === 'Google Trust Services' || (c.sources || []).includes('gcpcloud')) });
  }
  const dc = digicertSettings(env), sg = sectigoSettings(env);
  add('digicert', 'DigiCert', { key: 'digicert', inUse: dc.mode === 'on' || collectors.has('digicert'), off: dc.mode !== 'on', issued: certsOf(inv, c => c.provider === 'DigiCert') });
  add('sectigo', 'Sectigo', { key: 'sectigo', inUse: sg.mode !== 'off' && sg.mode !== 'incomplete', off: sg.mode === 'off' || sg.mode === 'incomplete', issued: certsOf(inv, c => c.provider === 'Sectigo'),
    endpoints: sg.base ? [{ host: new URL(sg.base).hostname, port: 443, label: 'SCM API' }] : CATALOG.sectigo.endpoints });
  return rows;
}

// TLS services: what the sweep found (tls://host:port), the names on live public certificates, and extra endpoints
// from the site config (pqc.endpoints).
export function serviceEndpoints(inv, extra = []) {
  const seen = new Map();
  for (const c of inv.certificates || []) {
    for (const o of c.observations || []) {
      if (o.collector !== 'tlsscan' || !o.target) continue;
      const m = String(o.target).match(/^(.+):(\d+)$/);
      if (m && !seen.has(o.target)) seen.set(o.target, { host: m[1], port: Number(m[2]), label: c.commonName || c.subject || '', source: 'TLS sweep' });
    }
  }
  // Names on live public certificates (Let's Encrypt or found in CT logs): the sites they protect, on port 443.
  const publicNames = (inv.certificates || []).filter(c => (/^Let's Encrypt$/.test(c.provider || '') || (c.sources || []).includes('ct'))
    && c.status !== 'Expired' && c.status !== 'Revoked' && !c.replacedBy).flatMap(c => c.dnsNames || []);
  for (const name of [...new Set(publicNames.map(n => String(n).toLowerCase()))].filter(n => /^[a-z0-9.-]{1,253}$/.test(n)).slice(0, 30)) {
    if (!seen.has(`${name}:443`)) seen.set(`${name}:443`, { host: name, port: 443, label: 'public certificate', source: 'Public certificate' });
  }
  for (const e of Array.isArray(extra) ? extra : []) {
    const host = String(e?.host || '').trim(), port = Number(e?.port || 443);
    if (/^[A-Za-z0-9.-]{1,253}$/.test(host) && port > 0 && port < 65536 && !seen.has(`${host}:${port}`)) seen.set(`${host}:${port}`, { host, port, label: String(e.label || '').slice(0, 100), source: 'config' });
  }
  return [...seen.values()].sort((a, b) => `${a.host}:${a.port}`.localeCompare(`${b.host}:${b.port}`, 'en', { numeric: true }));
}

// ---- Grading one TLS endpoint against NSA action 2 ----
const RANK = { ok: 0, info: 1, warn: 2, bad: 3 };
const G = Object.fromEntries(GROUPS.map(g => [g.name, g]));
const S12 = Object.fromEntries(SUITES12.map(s => [s.name, s]));
export const LEVELS = ['CNSA 2.0 ready', 'Post-quantum hybrid', 'Classical', 'Legacy', 'No answer', 'Not checked'];
export function gradeEndpoint(r) {
  if (!r) return { level: 'Not checked', grade: 'info', findings: [] };
  if (!r.reachable) return { level: 'No answer', grade: 'info', findings: [{ sev: 'info', text: `No TLS answer (${r.error || 'closed'}): the host is down, blocked, or not a TLS service from the c360 container.` }] };
  const f = [], add = (sev, text) => f.push({ sev, text });
  const v = r.versions || {};
  const old = ['TLS 1.0', 'TLS 1.1'].filter(x => v[x]);
  if (old.length) add('bad', `${old.join(' and ')} still on: turn off (NSA action 2: TLS 1.3, or TLS 1.2 where 1.3 is not possible).`);
  if (!v['TLS 1.3']) add('warn', v['TLS 1.2'] ? 'No TLS 1.3: upgrade or configure it (NSA action 2). Until then TLS 1.2 with CNSA 1.0 suites only.' : 'Neither TLS 1.3 nor TLS 1.2: record it in the mitigation plan (NSA action 6).');
  const groups = r.groups || [];
  const cnsa2 = groups.filter(g => G[g]?.cnsa2), pq = groups.filter(g => G[g]?.pq && !G[g]?.obsolete);
  if (cnsa2.length) add('ok', `ML-KEM-1024 key exchange: ${cnsa2.join(', ')} (CNSA 2.0).`);
  else if (pq.length) add('info', `Post-quantum hybrid key exchange: ${pq.join(', ')}. Protects against "harvest now, decrypt later", but the CNSA 2.0 set is ML-KEM-1024 (SecP384r1MLKEM1024 or MLKEM1024).`);
  else if (v['TLS 1.3']) add('warn', 'No ML-KEM key exchange: traffic recorded today can be decrypted once a large quantum computer exists. Enable X25519MLKEM768 at least, SecP384r1MLKEM1024 for CNSA 2.0 (RFC 10024).');
  if (groups.some(g => G[g]?.obsolete)) add('warn', 'Accepts the pre-standard X25519Kyber768Draft00 group: replace it with X25519MLKEM768.');
  const weakGroups = groups.filter(g => !G[g]?.pq && !G[g]?.cnsa1);
  if (weakGroups.length) add(groups.some(g => G[g]?.weak || is256(g)) ? 'warn' : 'info', `Also accepts ${weakGroups.join(', ')}: not CNSA. NSA asks to remove weaker elliptic curves and DH groups once clients allow it.${weakGroups.some(is256) ? ` ${CURVE_256_NOTE}` : ''}`);
  const s12 = r.suites12 || [];
  const broken = s12.filter(s => S12[s]?.broken), noPfs = s12.filter(s => S12[s]?.noPfs && !S12[s]?.broken), sha1cbc = s12.filter(s => S12[s]?.weak && !S12[s]?.noPfs);
  if (broken.length) add('bad', `Broken TLS 1.2 suites: ${broken.join(', ')}.`);
  if (noPfs.length) add('warn', `TLS 1.2 suites without forward secrecy (RSA key transport): ${noPfs.join(', ')}.`);
  if (sha1cbc.length) add('info', `TLS 1.2 CBC suites with SHA-1: ${sha1cbc.join(', ')}.`);
  if (v['TLS 1.2'] && s12.length && !s12.some(s => S12[s]?.cnsa1)) add('warn', 'No CNSA 1.0 suite in TLS 1.2 (ECDHE with AES-256-GCM-SHA384).');
  if (v['TLS 1.3'] && (r.suites13 || []).length && !(r.suites13 || []).includes('TLS_AES_256_GCM_SHA384')) add('warn', 'TLS 1.3 without TLS_AES_256_GCM_SHA384 (AES-256 is the CNSA suite).');
  if (r.certificate?.keyAlgorithm) {
    const cls = classifyAlgorithm(r.certificate.keyAlgorithm);
    if (cls === 'legacy') add(is256(r.certificate.keyAlgorithm) ? 'warn' : 'info', `Server certificate key ${r.certificate.keyAlgorithm}: below CNSA 1.0. Next renewal: RSA 3072+ or P-384, ML-DSA-87 once the CA and clients support it.${is256(r.certificate.keyAlgorithm) ? ` ${CURVE_256_NOTE}` : ''}`);
    else add('ok', `Server certificate key ${r.certificate.keyAlgorithm} (${CLASS_LABEL[cls]}).`);
  }
  const grade = f.reduce((g, x) => (RANK[x.sev] > RANK[g] ? x.sev : g), 'ok');
  const level = old.length || broken.length ? 'Legacy'
    : v['TLS 1.3'] && cnsa2.length ? 'CNSA 2.0 ready'
      : v['TLS 1.3'] && pq.length ? 'Post-quantum hybrid'
        : 'Classical';
  return { level, grade, findings: f };
}

// ---- Provider readiness (NSA actions 3 and 4) ----
export function gradeProvider(p) {
  const best = [...p.pqc, ...p.classical].map(classifyAlgorithm).reduce((b, c) => (CLASS_RANK[c] > CLASS_RANK[b] ? c : b), 'unknown');
  const issuedClasses = byClass(p.issued || []);
  const findings = [];
  const add = (sev, text) => findings.push({ sev, text });
  if (p.pqcStatus === 'available') add('info', 'Can issue ML-DSA-87 (CNSA 2.0) on a new CA: plan a PQC issuing CA (NSA action 3).');
  if (p.pqcStatus === 'roadmap' || p.pqcStatus === 'none') add('info', 'No post-quantum certificates from this provider yet: use the strongest classical option (CNSA 1.0) and watch the roadmap.');
  if (issuedClasses.legacy) add('warn', `${issuedClasses.legacy} certificate(s) from this provider use keys below CNSA 1.0 (RSA 2048, P-256): reissue with RSA 3072+ or P-384 at the next renewal (NSA action 4).`);
  for (const n of p.caKeys || []) {
    const cls = classifyAlgorithm(n.alg);
    if (cls === 'legacy') add(n.role === 'Root' || /root/i.test(n.role || '') || is256(n.alg) ? 'warn' : 'info', `${n.role || 'CA'} ${n.name}: ${n.alg} key. NSA: roots of trust at RSA 3072 or P-384 at least (action 3).${is256(n.alg) ? ` ${CURVE_256_NOTE}` : ''}`);
  }
  const grade = findings.reduce((g, x) => (RANK[x.sev] > RANK[g] ? x.sev : g), 'ok');
  return { best, bestLabel: CLASS_LABEL[best], issuedClasses, issuedAlgorithms: algCounts((p.issued || []).map(c => c.keyAlgorithm)), findings, grade };
}

// ---- Live check ----
// The certificate the server presents (key algorithm only), through Node's own TLS client.
export function peerCertificate(host, port, { timeoutMs = 4000 } = {}) {
  return new Promise(resolve => {
    const sock = tls.connect({ host, port, servername: /^[\d.]+$/.test(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const x = sock.getPeerX509Certificate?.();
      const d = x?.publicKey?.asymmetricKeyDetails || {};
      const t = x?.publicKey?.asymmetricKeyType;
      const keyAlgorithm = !x ? null : t === 'rsa' || t === 'rsa-pss' ? `RSA ${d.modulusLength}` : t === 'ec' ? ({ prime256v1: 'EC P-256', secp384r1: 'EC P-384', secp521r1: 'EC P-521' }[d.namedCurve] || `EC ${d.namedCurve}`) : (t || '').toUpperCase();
      resolve(x ? { keyAlgorithm, subject: x.subject.replace(/\n/g, ', '), issuer: x.issuer.replace(/\n/g, ', '), notAfter: new Date(x.validTo).toISOString(), negotiated: sock.getProtocol() } : null);
      sock.destroy();
    });
    sock.on('error', () => resolve(null));
    sock.on('timeout', () => { sock.destroy(); resolve(null); });
  });
}

export async function runPqcScan(targets, { probe = probeEndpoint, peer = peerCertificate, now = () => new Date(), concurrency = 4 } = {}) {
  const results = {};
  const queue = [...new Map(targets.map(t => [`${t.host}:${t.port}`, t])).values()];
  async function worker() {
    while (queue.length) {
      const t = queue.shift();
      const key = `${t.host}:${t.port}`;
      try {
        const r = await probe(t.host, t.port);
        if (r.reachable) r.certificate = await peer(t.host, t.port);
        results[key] = { ...r, checkedAt: now().toISOString() };
      } catch (err) { results[key] = { target: key, reachable: false, error: String(err?.message || err).slice(0, 200), checkedAt: now().toISOString() }; }
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, concurrency) }, worker));
  return { at: now().toISOString(), results };
}

export function createPqcStore(dir) {
  const file = path.join(dir, 'pqc-scan.json');
  return {
    file,
    read() { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } },
    write(scan) { mkdirSync(dir, { recursive: true }); writeFileSync(file, JSON.stringify(scan, null, 1)); return scan; }
  };
}

// Everything the PQC readiness page shows: providers (catalog + live endpoint + what they issued), TLS services,
// inventory by class, and the summary tiles.
export function pqcView(inv, scan, { env = process.env, extra = [], luna } = {}) {
  const results = scan?.results || {};
  const ep = e => { const r = results[`${e.host}:${e.port}`] || null; return { ...e, result: r, ...gradeEndpoint(r) }; };
  const providers = configuredProviders(inv, env, luna === undefined ? {} : { luna }).map(p => {
    const { issued, ...rest } = p;
    return { ...rest, issuedCount: (issued || []).length, endpoints: p.endpoints.map(ep), readiness: gradeProvider(p) };
  });
  const services = serviceEndpoints(inv, extra).map(ep);
  const inScope = certsOf(inv, () => true);
  const classes = byClass(inScope);
  const allEndpoints = [...providers.flatMap(p => p.endpoints), ...services];
  const checked = allEndpoints.filter(e => e.result);
  const count = l => checked.filter(e => e.level === l).length;
  const caLegacy = providers.flatMap(p => (p.caKeys || []).filter(n => classifyAlgorithm(n.alg) === 'legacy'));
  return {
    advisory: ADVISORY, actions: NSA_ACTIONS, deadlines: DEADLINES.map(d => ({ ...d, daysLeft: Math.ceil((Date.parse(`${d.date}T23:59:59Z`) - Date.now()) / 86400000) })),
    catalogChecked: CATALOG_CHECKED, scannedAt: scan?.at || null,
    providers, services, classes, classLabels: CLASS_LABEL, levels: LEVELS,
    summary: {
      endpoints: allEndpoints.length, checked: checked.length, cnsa2: count('CNSA 2.0 ready'), hybrid: count('Post-quantum hybrid'),
      classical: count('Classical'), legacy: count('Legacy'), noAnswer: count('No answer'),
      providers: providers.length, providersPqc: providers.filter(p => p.pqc.some(a => classifyAlgorithm(a) === 'cnsa2')).length,
      certificates: inScope.length, belowCnsa1: classes.legacy, caBelowRule: caLegacy.length
    }
  };
}

// All endpoints a scan covers, in one list.
export function scanTargets(inv, { env = process.env, extra = [], luna } = {}) {
  const v = pqcView(inv, null, { env, extra, luna });
  return [...v.providers.flatMap(p => p.endpoints), ...v.services].map(({ host, port }) => ({ host, port }));
}
