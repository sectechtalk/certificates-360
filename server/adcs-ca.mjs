// AD CS: what each CA actually issued (issued certificates review) and the state of the CA itself (hierarchy and
// health). Fed by the same read-only adcsaudit run as the hardening audit (tools/Invoke-C360AdcsAudit.ps1):
//   issued  { ca, days, truncated, rows[] { id, requester, caller, template, requestSubject, submitted, sanAttribute,
//             subject, serial, thumbprint, notBefore, notAfter, sans[], ekus[], ekuPresent, sidExtension } }
//   health  { ca, caType, roleSeparation, auditFilter, validityPeriod/Units, crlPeriod/Units, deltaPeriod/Units,
//             keyProvider, keyProviderType, keyAlgorithm, hashAlgorithm, caCerts[], crlFiles[], urls[], osAudit }
//   pki[]   certificates the forest trusts or publishes: { subject, issuer, thumbprint, notBefore, notAfter, keySize,
//             keyAlgorithm, signatureAlgorithm, where[] ('root' | 'aia' | 'ntauth' | 'enrollment:<CA>') }
// Read-only: c360 reports; revoking a certificate or changing a CA stays a person's change.

const str = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
const int = v => (v === null || v === undefined || v === '' || Number.isNaN(Number(v)) ? null : Number(v) | 0);
const arr = v => (Array.isArray(v) ? v : v && typeof v === 'object' ? [v] : []);
const list = (v, n = 300, max = 50) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]).map(x => str(x, n)).filter(Boolean).slice(0, max);
const iso = v => { const s = str(v, 40); return s && !Number.isNaN(Date.parse(s)) ? new Date(Date.parse(s)).toISOString() : null; };
const OID = /^\d+(\.\d+)+$/;
const HEX = v => { const s = str(v, 128); return s && /^[0-9A-Fa-f]+$/.test(s) ? s.toUpperCase() : null; };

export const EKU = { clientAuth: '1.3.6.1.5.5.7.3.2', pkinit: '1.3.6.1.5.2.3.4', smartCard: '1.3.6.1.4.1.311.20.2.2', any: '2.5.29.37.0' };
const AUTH = [EKU.clientAuth, EKU.pkinit, EKU.smartCard, EKU.any];
const REF = {
  cpo: 'https://posts.specterops.io/certified-pre-owned-d95910965cd2',
  binding: 'https://support.microsoft.com/help/5014754',
  crl: 'https://learn.microsoft.com/windows-server/networking/core-network-guide/cncg/server-certs/configure-the-cdp-and-aia-extensions-on-ca1',
  audit: 'https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-certification-services',
  hsm: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ad-cs-security-guidance',
  roles: 'https://learn.microsoft.com/windows-server/identity/ad-cs/role-based-administration'
};
const MITRE = 'T1649 Steal or Forge Authentication Certificates';

// ---- Cleaning (known fields only, bounded) ----
export function cleanIssued(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const rows = arr(raw.rows).slice(0, 20000).map(r => (r && typeof r === 'object' ? {
    id: int(r.id), requester: str(r.requester, 200), caller: str(r.caller, 200), template: str(r.template, 200), requestSubject: str(r.requestSubject, 500),
    submitted: iso(r.submitted), sanAttribute: str(r.sanAttribute, 500), subject: str(r.subject, 500), serial: HEX(r.serial), thumbprint: HEX(r.thumbprint),
    notBefore: iso(r.notBefore), notAfter: iso(r.notAfter), sans: list(r.sans, 300, 30), ekus: list(r.ekus, 100, 30).filter(x => OID.test(x)),
    ekuPresent: r.ekuPresent === true, sidExtension: r.sidExtension === true
  } : null)).filter(r => r && r.id !== null);
  return { ca: str(raw.ca, 200), days: int(raw.days), truncated: raw.truncated === true, rows };
}
const cleanUrlCheck = u => (u && typeof u === 'object' && str(u.url, 600) ? {
  url: str(u.url, 600), kind: ['crl', 'cert', 'ocsp'].includes(u.kind) ? u.kind : 'cert', from: str(u.from, 60), ok: u.ok === true,
  status: str(u.status, 20), error: str(u.error, 300), thisUpdate: iso(u.thisUpdate), nextUpdate: iso(u.nextUpdate), delta: u.delta === true
} : null);
// Windows gives no friendly name for the post-quantum OIDs (ML-DSA, FIPS 204): show the algorithm name instead.
const ALG_OIDS = { '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87' };
export const algName = v => { const s = str(v, 60); return s ? (ALG_OIDS[s] || s) : s; };
const cleanCert = c => (c && typeof c === 'object' && HEX(c.thumbprint) ? {
  subject: str(c.subject, 500), issuer: str(c.issuer, 500), thumbprint: HEX(c.thumbprint), serial: HEX(c.serial), notBefore: iso(c.notBefore), notAfter: iso(c.notAfter),
  keyAlgorithm: algName(c.keyAlgorithm), keySize: int(c.keySize), signatureAlgorithm: algName(c.signatureAlgorithm), current: c.current === true,
  where: list(c.where, 220, 20), cdp: arr(c.cdp).map(u => str(u?.url, 600)).filter(Boolean).slice(0, 10),
  aia: arr(c.aia).map(u => (str(u?.url, 600) ? { url: str(u.url, 600), method: u.method === 'ocsp' ? 'ocsp' : 'caIssuers' } : null)).filter(Boolean).slice(0, 10)
} : null);
export function cleanHealth(raw) {
  if (!raw || typeof raw !== 'object') return null;
  return {
    ca: str(raw.ca, 200), caType: int(raw.caType), roleSeparation: int(raw.roleSeparation), auditFilter: int(raw.auditFilter),
    validityPeriod: str(raw.validityPeriod, 20), validityUnits: int(raw.validityUnits), crlPeriod: str(raw.crlPeriod, 20), crlUnits: int(raw.crlUnits),
    deltaPeriod: str(raw.deltaPeriod, 20), deltaUnits: int(raw.deltaUnits), crlPublication: list(raw.crlPublication, 400, 20), aiaPublication: list(raw.aiaPublication, 400, 20),
    keyProvider: str(raw.keyProvider, 200), keyProviderType: int(raw.keyProviderType), keyAlgorithm: str(raw.keyAlgorithm, 60), hashAlgorithm: str(raw.hashAlgorithm, 60),
    caCerts: arr(raw.caCerts).slice(0, 20).map(cleanCert).filter(Boolean),
    crlFiles: arr(raw.crlFiles).slice(0, 50).map(f => (f && str(f.name, 200) ? { name: str(f.name, 200), thisUpdate: iso(f.thisUpdate), nextUpdate: iso(f.nextUpdate), delta: f.delta === true } : null)).filter(Boolean),
    urls: arr(raw.urls).slice(0, 40).map(cleanUrlCheck).filter(Boolean),
    osAudit: str(raw.osAudit, 60), osName: str(raw.osName, 120), osBuild: int(raw.osBuild), osUbr: int(raw.osUbr)
  };
}
export const cleanPki = raw => arr(raw).slice(0, 200).map(cleanCert).filter(Boolean);

// An ML-DSA (post-quantum) CA: by its key algorithm, its key storage provider name, or its current CA certificate.
export const isMlDsaCa = h => Boolean(h && (/ML-?DSA/i.test(`${h.keyAlgorithm || ''} ${h.keyProvider || ''}`) || (h.caCerts || []).some(c => c.current && /ML-?DSA/i.test(c.keyAlgorithm || ''))));

// ---- Shared helpers ----
const DAY = 86400000;
const daysLeft = (iso, now) => (iso ? Math.floor((Date.parse(iso) - now.getTime()) / DAY) : null);
const cnOf = dn => { const m = /(?:^|,\s*)CN=([^,]+)/i.exec(dn || ''); return m ? m[1].trim() : (dn || ''); };
// "CONTOSO\jdoe" -> { sam: 'jdoe', computer: false }; "CONTOSO\WEB01$" -> { sam: 'web01$', computer: true }
const account = s => { const sam = String(s || '').split('\\').pop().toLowerCase(); return { sam, computer: sam.endsWith('$'), bare: sam.replace(/\$$/, '') }; };
const upnsOf = sans => sans.map(s => /Principal Name=([^\s,]+)/i.exec(s)?.[1]).filter(Boolean);
const PRIVILEGED = /^(administrator|admin|krbtgt|root)$|adm(in)?$|^adm(in)?[-_.]|[-_.]adm(in)?$/i;
const isPrivileged = name => PRIVILEGED.test(String(name || '').split('@')[0].split('\\').pop());
const SEV = ['critical', 'high', 'medium', 'low'];
const bySev = (a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity);
// Template types meant for computers: a user account requesting one is unexpected.
const COMPUTER_TEMPLATES = new Set(['machine', 'workstation', 'domaincontroller', 'domaincontrollerauthentication', 'kerberosauthentication', 'directoryemailreplication', 'ipsecintermediateoffline', 'ipsecintermediateonline', 'ras and ias server', 'rasandiasserver']);

// ---- Issued certificates review ----
// templates: the hardening audit's template rows for this forest ({ name, displayName, oid?, esc[], clientAuth, suppliesSubject }).
export function reviewIssued(issued, { templates = [], forest = null, now = new Date() } = {}) {
  if (!issued) return null;
  const byName = new Map(), byOid = new Map();
  for (const t of templates) { byName.set(t.name.toLowerCase(), t); if (t.displayName) byName.set(t.displayName.toLowerCase(), t); if (t.oid) byOid.set(t.oid, t); }
  const ca = issued.ca || 'CA';
  const rows = issued.rows.map(r => {
    const t = (r.template && (byOid.get(r.template) || byName.get(r.template.toLowerCase()))) || null;
    const templateName = t ? t.displayName || t.name : (r.template || 'none (no template)');
    const ekus = r.ekus;
    const auth = r.ekuPresent ? ekus.some(e => AUTH.includes(e)) : t ? t.clientAuth : true;
    const upns = upnsOf(r.sans);
    const who = account(r.requester), caller = account(r.caller);
    const valid = r.notAfter ? Date.parse(r.notAfter) > now.getTime() : true;
    const flags = [];
    const risky = t ? t.esc.filter(e => ['ESC1', 'ESC2', 'ESC3', 'ESC4', 'ESC13', 'ESC15'].includes(e)) : [];
    if (risky.length) flags.push({ code: 'risky-template', label: `Issued from a template with ${risky.join(', ')}`, severity: auth ? 'high' : 'medium' });
    const nameChosen = (t && t.suppliesSubject) || !!r.sanAttribute;
    const otherUpns = upns.filter(u => u.split('@')[0].toLowerCase() !== who.bare);
    if (auth && nameChosen && otherUpns.length && who.sam) flags.push({ code: 'name-mismatch', label: `Names ${otherUpns.join(', ')}, requested by ${r.requester}`, severity: otherUpns.some(isPrivileged) ? 'critical' : 'high' });
    if (r.sanAttribute) flags.push({ code: 'san-attribute', label: `SAN added through request attributes (${r.sanAttribute})`, severity: auth ? 'critical' : 'high' });
    if (r.caller && r.requester && caller.sam !== who.sam) flags.push({ code: 'on-behalf', label: `Requested by ${r.caller} on behalf of ${r.requester}`, severity: 'medium' });
    if (auth && !flags.some(f => f.code === 'name-mismatch') && (isPrivileged(who.sam) || upns.some(isPrivileged))) flags.push({ code: 'privileged', label: `Logon certificate for a privileged account (${[r.requester, ...upns].filter(Boolean).join(', ')})`, severity: 'medium' });
    const tKey = (t?.name || r.template || '').toLowerCase();
    if (!who.computer && who.sam && COMPUTER_TEMPLATES.has(tKey)) flags.push({ code: 'user-on-computer-template', label: `User account ${r.requester} enrolled for computer template ${templateName}`, severity: 'medium' });
    if (auth && !r.sidExtension && (upns.length || who.computer)) flags.push({ code: 'no-sid', label: 'No SID security extension: domain controllers fall back to weak name mapping', severity: 'low' });
    flags.sort(bySev);
    return { ca, forest, id: r.id, requester: r.requester, caller: r.caller, template: templateName, templateKnown: !!t, subject: r.subject, subjectCn: cnOf(r.subject),
      sans: r.sans, upns, ekus, auth, sidExtension: r.sidExtension, sanAttribute: r.sanAttribute, serial: r.serial, thumbprint: r.thumbprint,
      submitted: r.submitted, notBefore: r.notBefore, notAfter: r.notAfter, valid, flags, severity: flags[0]?.severity || null };
  }).sort((a, b) => (b.id || 0) - (a.id || 0));

  // Findings for the tracker: incidents one by one (a certificate in someone else's name), patterns grouped.
  const findings = [];
  const live = rows.filter(r => r.valid && r.flags.length);
  const base = (code, object) => ({ source: 'issued', esc: ISSUED_CHECKS[code].esc, objectType: 'issued', object, forest, ca, mitre: MITRE, id: `issued|${code}|${ca}|${object}`.toLowerCase() });
  for (const r of live) for (const f of r.flags.filter(x => ['name-mismatch', 'san-attribute', 'privileged'].includes(x.code))) {
    findings.push({ ...base(f.code, `request ${r.id}`), severity: f.severity, title: ISSUED_CHECKS[f.code].title, principals: r.requester,
      detail: `${ca} request ${r.id} (${r.template}), issued ${(r.notBefore || '').slice(0, 10)}, valid to ${(r.notAfter || '').slice(0, 10)}: ${f.label}. Subject ${r.subject || 'empty'}${r.sans.length ? `; SAN ${r.sans.join(', ')}` : ''}.`,
      fix: ISSUED_CHECKS[f.code].fix(r), reference: ISSUED_CHECKS[f.code].reference, requests: [r.id] });
  }
  const groups = new Map();
  for (const r of live) for (const f of r.flags.filter(x => !['name-mismatch', 'san-attribute', 'privileged'].includes(x.code))) {
    const key = `${f.code}|${f.code === 'on-behalf' ? `${r.caller} for ${r.template}` : r.template}`;
    if (!groups.has(key)) groups.set(key, { code: f.code, object: f.code === 'on-behalf' ? `${r.caller} for ${r.template}` : r.template, severity: f.severity, rows: [] });
    const g = groups.get(key); g.rows.push(r); if (SEV.indexOf(f.severity) < SEV.indexOf(g.severity)) g.severity = f.severity;
  }
  for (const g of groups.values()) {
    const ids = g.rows.map(r => r.id);
    findings.push({ ...base(g.code, g.object), severity: g.severity, title: ISSUED_CHECKS[g.code].title, principals: [...new Set(g.rows.map(r => r.requester).filter(Boolean))].slice(0, 8).join(', '),
      detail: `${ca}: ${g.rows.length} valid certificate${g.rows.length === 1 ? '' : 's'} (${g.object}): ${g.rows[0].flags.find(f => f.code === g.code).label}. Requests ${ids.slice(0, 15).join(', ')}${ids.length > 15 ? ` and ${ids.length - 15} more` : ''}.`,
      fix: ISSUED_CHECKS[g.code].fix(g.rows[0]), reference: ISSUED_CHECKS[g.code].reference, requests: ids });
  }
  findings.sort((a, b) => bySev(a, b) || a.title.localeCompare(b.title) || a.object.localeCompare(b.object));
  const count = s => findings.filter(f => f.severity === s).length;
  return { ca, forest, days: issued.days, truncated: issued.truncated, rows, findings,
    summary: { ca, forest, certificates: rows.length, valid: rows.filter(r => r.valid).length, flagged: live.length, logon: rows.filter(r => r.valid && r.auth).length,
      critical: count('critical'), high: count('high'), medium: count('medium'), low: count('low'), findings: findings.length, days: issued.days, truncated: issued.truncated } };
}
const REVOKE = 'If it is not approved: revoke it (certsrv.msc > Issued Certificates > the request > All Tasks > Revoke Certificate, reason Key Compromise; a change: get approval first), then publish a new CRL (certutil -crl).';
export const ISSUED_CHECKS = {
  'risky-template': { esc: 'Issued: risky template', title: 'Certificates issued from a template with an attack path', reference: REF.cpo,
    fix: r => `Review each request with its requester and confirm it was expected. ${REVOKE} Close the path on the template itself (see the finding for ${r.template} on the AD CS hardening page); certificates already issued keep working until revoked or expired.` },
  'name-mismatch': { esc: 'Issued: name mismatch', title: 'Certificate names someone other than the requester', reference: REF.cpo,
    fix: r => `Treat as a possible ESC1 abuse until explained. Ask ${r.requester} (and their manager) why request ${r.id} names ${r.upns.join(', ')}. ${REVOKE} Check domain controller logons with this certificate (event 4768 with certificate details, serial ${r.serial || 'see the row'}), and close the template path (build the subject from Active Directory or require manager approval).` },
  'san-attribute': { esc: 'Issued: SAN attribute', title: 'SAN supplied through request attributes (ESC6 use)', reference: REF.cpo,
    fix: r => `The CA accepted a requester-chosen SAN (EDITF_ATTRIBUTESUBJECTALTNAME2 or a policy module allowed it). Confirm request ${r.id} with ${r.requester}. ${REVOKE} Turn the flag off on the CA: certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart certsvc (a change: plan it with the CA owner).` },
  'on-behalf': { esc: 'Issued: on behalf', title: 'Certificates requested on behalf of another account', reference: REF.cpo,
    fix: r => `Confirm ${r.caller} is an approved enrollment agent for ${r.template}. On the CA, limit enrollment agents to named templates and users (certsrv.msc > CA properties > Enrollment Agents > Restrict enrollment agents). ${REVOKE}` },
  privileged: { esc: 'Issued: privileged account', title: 'Logon certificate for a privileged account', reference: REF.cpo,
    fix: r => `Confirm the certificate for ${[r.requester, ...r.upns].filter(Boolean).join(', ')} (request ${r.id}) is expected; a certificate keeps working after the password is reset. Keep privileged logon certificates on smart cards or TPM keys with a short lifetime. ${REVOKE}` },
  'user-on-computer-template': { esc: 'Issued: unexpected account', title: 'User account enrolled for a computer template', reference: REF.cpo,
    fix: r => `Computer templates (${r.template}) should be enrolled by computer accounts. Remove Enroll for user groups from the template (certtmpl.msc > Security) and review the requests listed. ${REVOKE}` },
  'no-sid': { esc: 'Issued: weak mapping', title: 'Logon certificates without the SID security extension', reference: REF.binding,
    fix: r => `These certificates carry no requester SID (template ${r.template} lets the requester supply the subject, or the CA disables the extension). Put every domain controller in Full Enforcement (StrongCertificateBindingEnforcement = 2, KB5014754) so they need a strong mapping, and add strong mappings (altSecurityIdentities) where a certificate must keep working.` }
};

// ---- CA hierarchy and health ----
const CA_TYPE = { 0: 'Enterprise root', 1: 'Enterprise subordinate', 3: 'Standalone root', 4: 'Standalone subordinate' };
const AUDIT_BITS = [[1, 'start and stop'], [2, 'backup and restore'], [4, 'certificate requests'], [8, 'revocations'], [16, 'security settings'], [32, 'key archival'], [64, 'CA configuration']];
const HARDWARE_KSP = /safenet|luna|thales|ncipher|entrust|utimaco|cavium|marvell|yubihsm|fortanix|securosys|hsm|cloud hsm|platform crypto/i;
export const keyStorage = provider => (!provider ? 'unknown' : HARDWARE_KSP.test(provider) ? 'hardware' : /microsoft|software|strong|enhanced|base/i.test(provider) ? 'software' : 'unknown');

// One forest's CA hierarchy: every CA certificate seen (AD, NTAuth, enrollment services, the CA's own store), linked by issuer.
export function caHierarchy(pki = [], health = null, cas = [], now = new Date()) {
  const nodes = new Map();
  const add = (c, where) => {
    if (!c?.thumbprint) return;
    const n = nodes.get(c.thumbprint) || { ...c, where: [] };
    n.where = [...new Set([...n.where, ...(c.where || []), ...(where ? [where] : [])])];
    nodes.set(c.thumbprint, n);
  };
  for (const c of pki) add(c);
  for (const c of health?.caCerts || []) add(c, c.current ? 'local:current' : 'local:previous');
  const list = [...nodes.values()];
  const bySubject = new Map();
  for (const n of list) { const k = (n.subject || '').toLowerCase(); if (!bySubject.has(k)) bySubject.set(k, []); bySubject.get(k).push(n); }
  const enrollNames = new Set(cas.map(c => c.name.toLowerCase()));
  const out = list.map(n => {
    const self = (n.subject || '').toLowerCase() === (n.issuer || '').toLowerCase();
    const parents = self ? [] : (bySubject.get((n.issuer || '').toLowerCase()) || []);
    const parent = parents.sort((a, b) => Date.parse(b.notAfter || 0) - Date.parse(a.notAfter || 0))[0] || null;
    const enrollment = n.where.filter(w => w.startsWith('enrollment:')).map(w => w.slice(11));
    const online = enrollment.length > 0 || n.where.some(w => w.startsWith('local:'));
    const role = self ? 'root' : online || enrollNames.has(cnOf(n.subject).toLowerCase()) ? 'issuing' : 'intermediate';
    return { thumbprint: n.thumbprint, name: cnOf(n.subject), subject: n.subject, issuer: n.issuer, parent: parent?.thumbprint || null, parentName: self ? null : cnOf(n.issuer),
      role, online, offline: self && !online, enrollment, inNtAuth: n.where.includes('ntauth'), inRootStore: n.where.includes('root'), where: n.where,
      notBefore: n.notBefore, notAfter: n.notAfter, daysLeft: daysLeft(n.notAfter, now), keyAlgorithm: n.keyAlgorithm, keySize: n.keySize, signatureAlgorithm: n.signatureAlgorithm,
      current: n.where.includes('local:current'), cdp: n.cdp || [], aia: n.aia || [] };
  });
  const order = { root: 0, intermediate: 1, issuing: 2 };
  return out.sort((a, b) => order[a.role] - order[b.role] || a.name.localeCompare(b.name) || Date.parse(b.notAfter || 0) - Date.parse(a.notAfter || 0));
}

// Health checks for one forest: one row per check (pass / warn / fail / info), with severity, what was found and the fix.
export function caHealth({ health = null, pki = [], cas = [], forest = null, security = [], now = new Date() } = {}) {
  const hierarchy = caHierarchy(pki, health, cas, now);
  const checks = [];
  const ca = health?.ca || null;
  const c = (check, object, title, status, severity, detail, fix, reference = REF.crl) => checks.push({ id: `health|${check}|${object}`.toLowerCase(), check, forest, ca: object, title, status,
    severity: status === 'pass' || status === 'info' ? null : severity, detail, fix, reference });

  // CA certificates: every CA the forest knows (roots in AD, enterprise CAs, the CA we run on).
  for (const n of hierarchy) {
    if (n.where.includes('local:previous') && !n.where.some(w => w !== 'local:previous')) continue;   // an old renewal, kept only in the store
    const d = n.daysLeft;
    const who = `${n.role === 'root' ? (n.offline ? 'Offline root' : 'Root') : n.role === 'issuing' ? 'Issuing CA' : 'Intermediate CA'} ${n.name}`;
    const limit = n.role === 'root' ? 365 : 180;
    c('ca-cert', `${n.name} ${n.thumbprint.slice(0, 8)}`, `${who}: certificate validity`, d === null ? 'info' : d < 0 ? 'fail' : d < limit ? 'warn' : 'pass', d < 0 ? 'critical' : d < 90 ? 'high' : 'medium',
      `Valid to ${(n.notAfter || '').slice(0, 10)}${d === null ? '' : ` (${d} days)`}. ${n.keyAlgorithm || ''} ${n.keySize || ''} bit, signed ${n.signatureAlgorithm || 'unknown'}. Seen in: ${n.where.join(', ')}.`,
      n.role === 'root' ? `Plan the root renewal (certutil -renewCert on the root, then publish the new root to AD: certutil -dspublish -f <root.crt> RootCA) at least a year before expiry; issuing CAs cannot outlive it.`
        : `Renew the CA certificate (certsrv.msc > All Tasks > Renew CA Certificate; same key unless the key is weak or old) well before expiry; certificates it issues cannot outlive it.`);
    if ((n.keyAlgorithm || '').toUpperCase().includes('RSA') && n.keySize && n.keySize < 2048) c('ca-key-size', n.name, `${who}: key strength`, 'fail', 'high', `RSA ${n.keySize} bit.`, 'Renew the CA with a new key of at least RSA 2048 (3072 or 4096 for a root).', REF.hsm);
    if (/sha1|md5/i.test(n.signatureAlgorithm || '')) c('ca-sig', n.name, `${who}: signature hash`, 'fail', 'high', `Signed with ${n.signatureAlgorithm}.`, 'Renew the CA certificate signed with SHA-256 or stronger (CNGHashAlgorithm on the parent CA).', REF.hsm);
  }
  for (const n of hierarchy.filter(x => x.inNtAuth && x.daysLeft !== null && x.daysLeft < 0)) {
    c('ntauth-expired', n.name, `NTAuth store holds an expired CA (${n.name})`, 'warn', 'low', `Expired ${(n.notAfter || '').slice(0, 10)} and still in NTAuthCertificates.`, `Remove it after confirming nothing still uses it: certutil -viewdelstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,<forest DN>?cACertificate?base?objectclass=certificationAuthority".`);
  }

  if (!health) return { hierarchy, checks, roles: [], ca: null };

  const type = CA_TYPE[health.caType] || `type ${health.caType ?? 'unknown'}`;
  c('ca-type', ca, 'CA type and place in the hierarchy', health.caType === 0 ? 'warn' : 'pass', 'medium',
    `${ca} is an ${type} CA.${health.caType === 0 ? ' An online enterprise root means the root key sits on a domain-joined server; if it is compromised the whole forest PKI is.' : ''}`,
    health.caType === 0 ? 'Move to a two-tier hierarchy: an offline standalone root (no network, powered off) that signs an enterprise subordinate issuing CA, then retire this root once its certificates expire.' : 'Nothing to do.', REF.hsm);

  // Issued validity vs the CA's own remaining life.
  const cur = hierarchy.find(n => n.current);
  const unitDays = { Years: 365, Months: 30, Weeks: 7, Days: 1, Hours: 1 / 24 }[health.validityPeriod] || null;
  const maxIssuedDays = unitDays && health.validityUnits ? Math.round(unitDays * health.validityUnits) : null;
  if (cur && maxIssuedDays !== null) c('ca-vs-issued', ca, 'CA certificate outlives what it issues', cur.daysLeft >= maxIssuedDays ? 'pass' : 'warn', 'medium',
    `Issued certificates may last ${health.validityUnits} ${String(health.validityPeriod).toLowerCase()}; the CA certificate has ${cur.daysLeft} days left${cur.daysLeft < maxIssuedDays ? ', so new certificates are cut short' : ''}.`,
    'Renew the CA certificate before its remaining life drops below the longest validity it issues.');

  // Key storage and algorithms.
  const ks = keyStorage(health.keyProvider);
  // ML-DSA CAs: Microsoft documents only the Microsoft Software Key Storage Provider, so a software key is the known,
  // accepted gap there (a note, not a finding) until Microsoft or the HSM vendor supports ML-DSA CA keys.
  const mlDsaSoftware = ks === 'software' && isMlDsaCa(health);
  c('key-storage', ca, 'CA private key protection', ks === 'hardware' ? 'pass' : ks === 'software' && !mlDsaSoftware ? 'warn' : 'info', 'medium',
    `Key storage provider: ${health.keyProvider || 'not readable'}${health.keyAlgorithm ? `, ${health.keyAlgorithm}` : ''}${health.hashAlgorithm ? `, signs with ${health.hashAlgorithm}` : ''}. ${ks === 'software' ? 'The key is protected by the operating system only: anyone with admin rights on the CA can export it and forge certificates.' : ks === 'hardware' ? 'The key is in a hardware security module.' : ''}`,
    mlDsaSoftware ? 'Accepted for now: Microsoft documents only the Software Key Storage Provider for ML-DSA CAs. Restrict who is local admin on this CA and keep an encrypted offline backup of the key; move to an HSM once one supports ML-DSA CA keys.'
      : ks === 'software' ? 'Keep the key in an HSM (network or cloud HSM key storage provider) for production CAs; for a software key, restrict who is local admin on the CA and back the key up encrypted and offline.' : 'Nothing to do.', REF.hsm);
  if (/sha1|md5/i.test(health.hashAlgorithm || '')) c('ca-hash', ca, 'Hash used to sign certificates and CRLs', 'fail', 'high', `CNGHashAlgorithm = ${health.hashAlgorithm}.`, 'certutil -setreg ca\\csp\\CNGHashAlgorithm SHA256, then restart certsvc (a change).', REF.hsm);

  // CRLs this CA publishes (its CertEnroll folder).
  for (const f of health.crlFiles) {
    const left = f.nextUpdate ? (Date.parse(f.nextUpdate) - now.getTime()) / 3600000 : null;
    const span = f.nextUpdate && f.thisUpdate ? (Date.parse(f.nextUpdate) - Date.parse(f.thisUpdate)) / 3600000 : null;
    const st = left === null ? 'info' : left < 0 ? 'fail' : (span ? left < span * 0.2 : left < 24) ? 'warn' : 'pass';
    c('crl-file', `${ca} ${f.name}`, `${f.delta ? 'Delta CRL' : 'CRL'} ${f.name} is current`, st, st === 'fail' ? 'critical' : 'medium',
      left === null ? 'Next update not readable.' : `Next update ${f.nextUpdate.slice(0, 16).replace('T', ' ')} UTC (${left < 0 ? `${Math.round(-left)} hours ago: clients that check revocation now fail` : left < 48 ? `in ${Math.round(left)} hours` : `in ${Math.round(left / 24)} days`}).`,
      'Publish now: certutil -crl on the CA. If it keeps happening, check the certsvc service and the CRL publication schedule (CRL period and overlap).');
  }

  // CDP / AIA / OCSP addresses, fetched from the CA.
  const sources = [...new Set(health.urls.map(u => u.from))];
  for (const u of health.urls) {
    const left = u.nextUpdate ? (Date.parse(u.nextUpdate) - now.getTime()) / 3600000 : null;
    const span = u.nextUpdate && u.thisUpdate ? (Date.parse(u.nextUpdate) - Date.parse(u.thisUpdate)) / 3600000 : null;
    const parentCrl = u.from === 'CA certificate' && u.kind === 'crl';
    let st = u.ok ? 'pass' : 'fail', detail = u.ok ? `Answered (${u.status}).` : `Not reachable from ${ca}: ${u.error || 'no answer'}.`;
    if (u.ok && u.kind === 'crl' && left !== null) {
      detail += ` ${u.delta ? 'Delta CRL' : 'CRL'} next update ${u.nextUpdate.slice(0, 10)} (${left < 0 ? 'EXPIRED' : left < 48 ? `${Math.round(left)} hours` : `${Math.round(left / 24)} days`}).`;
      if (left < 0) st = 'fail'; else if (span ? left < span * 0.2 : left < 24) st = 'warn';
    }
    const what = u.kind === 'crl' ? (parentCrl ? 'Parent CA CRL (CDP in the CA certificate)' : 'CRL (CDP in issued certificates)') : u.kind === 'ocsp' ? 'OCSP responder' : (u.from === 'CA certificate' ? 'Parent CA certificate (AIA)' : 'CA certificate (AIA in issued certificates)');
    c(`url-${u.kind}`, u.url, `${what} answers`, st, !u.ok || (left !== null && left < 0) ? 'high' : 'medium', `${u.url}: ${detail}`,
      !u.ok ? `Make the address answer: for http, the web server or folder that serves ${u.kind === 'crl' ? 'CRLs' : 'CA certificates'} (and DNS for its name); for ldap, publish to AD (certutil -dspublish). Clients that cannot fetch it fail revocation checks.`
        : parentCrl ? 'The parent (often an offline root) CRL must be re-signed and copied out before it expires: power on the root, certutil -crl, copy the .crl to every CDP location and certutil -dspublish it, power the root off. Put the date in the calendar.'
          : 'Publish a new CRL (certutil -crl) and check the copy job to the web CDP.');
  }
  const httpCdp = health.urls.some(u => u.kind === 'crl' && /^https?:/i.test(u.url) && u.from === 'issued certificates');
  if (sources.includes('issued certificates') || health.urls.length) c('http-cdp', ca, 'Issued certificates carry an HTTP CDP', httpCdp ? 'pass' : 'warn', 'medium',
    httpCdp ? 'At least one http:// CRL address, so computers outside the domain can check revocation.' : 'Only ldap:// CRL addresses: computers that are not domain members, and many network devices, cannot check revocation.',
    'certsrv.msc > CA properties > Extensions > CRL Distribution Point: add http://<pki host>/pki/%3%8%9.crl with "Include in the CDP extension of issued certificates", copy CRLs there, restart certsvc.');
  if (!sources.includes('issued certificates')) c('urls-issued', ca, 'CDP and AIA of issued certificates checked', 'info', null, 'No certificate issued in the review window, so the addresses in issued certificates were not fetched.', 'Nothing to do; the next issued certificate is checked automatically.');

  // Roles: CA administrators, certificate managers, auditors; role separation.
  const role = r => security.filter(a => a.type === 'Allow' && a.rights.includes(r)).map(a => a.name || a.sid);
  const roles = [['ManageCA', 'CA administrator (Manage CA)'], ['ManageCertificates', 'Certificate manager (Issue and Manage Certificates)'], ['Auditor', 'Auditor (manage audit and security log)'], ['Operator', 'Backup operator'], ['Enroll', 'Request certificates'], ['Read', 'Read']]
    .map(([r, label]) => ({ right: r, label, holders: role(r) }));
  const both = role('ManageCA').filter(p => role('ManageCertificates').includes(p));
  c('role-separation', ca, 'CA roles held by different people (role separation)', health.roleSeparation === 1 ? 'pass' : both.length ? 'warn' : 'pass', 'low',
    `${health.roleSeparation === 1 ? 'Role separation is enforced.' : 'Role separation is not enforced.'} CA administrators: ${role('ManageCA').join(', ') || 'none listed'}. Certificate managers: ${role('ManageCertificates').join(', ') || 'none listed'}.${both.length && health.roleSeparation !== 1 ? ` ${both.join(', ')} hold${both.length === 1 ? 's' : ''} both.` : ''}`,
    'Give Manage CA and Issue and Manage Certificates to different groups (certsrv.msc > Properties > Security), then enforce it: certutil -setreg ca\\RoleSeparationEnabled 1 and restart certsvc. Plan it: with role separation on, one account can no longer do both jobs.', REF.roles);

  // Audit: the CA's own filter and the Windows audit policy both have to be on for CA events (4886-4899) to be logged.
  const missing = AUDIT_BITS.filter(([b]) => ((health.auditFilter || 0) & b) === 0).map(([, l]) => l);
  c('audit-filter', ca, 'CA auditing on for all seven event groups', health.auditFilter === null ? 'info' : missing.length ? 'fail' : 'pass', 'medium',
    health.auditFilter === null ? 'AuditFilter not readable.' : missing.length ? `AuditFilter = ${health.auditFilter}; not audited: ${missing.join(', ')}.` : 'AuditFilter = 127: every CA event group is audited.',
    'certutil -setreg CA\\AuditFilter 127, then restart certsvc (or certsrv.msc > Properties > Auditing: tick all).', REF.audit);
  const os = health.osAudit || '';
  c('audit-policy', ca, 'Windows audit policy: Certification Services', !os ? 'info' : /success and failure/i.test(os) ? 'pass' : 'fail', 'medium',
    os ? `Audit Certification Services = ${os}.` : 'auditpol not readable.',
    'Group Policy for CA servers: Advanced Audit Policy > Object Access > Audit Certification Services = Success and Failure (auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable). Forward events 4886-4899 to your SIEM.', REF.audit);

  return { hierarchy, checks, roles, ca, type, keyStorage: ks, keyProvider: health.keyProvider, maxIssuedDays,
    crlSchedule: health.crlUnits ? `${health.crlUnits} ${String(health.crlPeriod || '').toLowerCase()}${health.deltaUnits ? `, delta ${health.deltaUnits} ${String(health.deltaPeriod || '').toLowerCase()}` : ', no delta CRL'}` : null };
}

// Findings for the tracker from health checks that are not passing (info rows are notes, not findings).
export function healthFindings(health) {
  return (health?.checks || []).filter(x => x.status === 'fail' || x.status === 'warn').map(x => ({
    id: x.id, source: 'health', esc: `Health: ${x.check}`, objectType: 'ca', object: x.ca, forest: x.forest, ca: x.ca, severity: x.severity || 'low',
    title: x.title, detail: x.detail, fix: x.fix, reference: x.reference, principals: ''
  }));
}
