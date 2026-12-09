// AD CS hardening audit: turns the raw facts the adcsaudit collector reads (tools/Invoke-C360AdcsAudit.ps1) into
// findings against the known AD CS attack paths (ESC1-ESC16, "Certified Pre-Owned" and later research) and into
// a checklist of the Microsoft KB5005413 NTLM relay mitigations. Read-only: c360 reports, it never changes a CA.
//
// What the collector sends (envelope collector "adcsaudit", field adcs):
//   forest      { name, domains[] }
//   templates[] { name, displayName, schemaVersion, nameFlag, enrollmentFlag, privateKeyFlag, raSignature,
//                 ekus[], appPolicies[], issuancePolicies[], owner { sid, name }, aces[] }
//   cas[]       { name, dnsHostName, domain, published[], local, editFlags, interfaceFlags, disableExtensions[],
//                 security[] (CA permissions), aces[] (its AD enrollment service object), web { apps[] }, ntlm { ... } }
//   containers[] { name, owner, aces[] }   PKI containers in the configuration partition (ESC5)
//   oidGroupLinks[] { oid, name, group }   issuance policies linked to a group (ESC13)
// An ACE is { sid, name, type: 'Allow'|'Deny', rights: [...] } with rights named by the collector:
//   templates / AD objects: GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty, WriteProperty:<attr>,
//                           Enroll, AutoEnroll, AllExtendedRights
//   CA permissions:        ManageCA, ManageCertificates, Auditor, Operator, Read, Enroll
import { createHash } from 'node:crypto';
import { cleanIssued, cleanHealth, cleanPki, reviewIssued, caHealth, healthFindings } from './adcs-ca.mjs';
import { pqcCaChecks } from './pqc-adcs.mjs';
import { cleanLocksmith, locksmithCrossCheck } from './locksmith.mjs';

export const ADCS_SCHEMA = 'c360.adcs/1';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const MITRE = 'T1649 Steal or Forge Authentication Certificates';
const REF = {
  cpo: 'https://posts.specterops.io/certified-pre-owned-d95910965cd2',
  kb: 'https://support.microsoft.com/help/5005413',
  ekuwu: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019',
  binding: 'https://support.microsoft.com/help/5014754'
};

// Extended key usages that let a certificate log on to Active Directory (PKINIT / Schannel).
const EKU = { clientAuth: '1.3.6.1.5.5.7.3.2', pkinit: '1.3.6.1.5.2.3.4', smartCard: '1.3.6.1.4.1.311.20.2.2', any: '2.5.29.37.0', requestAgent: '1.3.6.1.4.1.311.20.2.1' };
const AUTH_EKUS = [EKU.clientAuth, EKU.pkinit, EKU.smartCard, EKU.any];
// Template flag bits (MS-CRTD). AD returns them as signed 32-bit numbers, so they are read with >>> 0.
const FLAG = { suppliesSubject: 0x1, suppliesSan: 0x10000, pendAll: 0x2, noSecurityExtension: 0x80000, exportable: 0x10 };
const CA_FLAG = { sanAttribute: 0x40000, enforceEncrypt: 0x200 };
const SID_EXTENSION = '1.3.6.1.4.1.311.25.2';

// ---- Who a principal is ----
// admin: the accounts that run the forest and the PKI anyway (a right held by them is expected).
// broad: groups that hold every user or computer, so "Domain Users can enroll" means anyone can.
// other: a named user or group; c360 cannot tell how tightly it is controlled, so the finding asks for a review.
const ADMIN_SIDS = { 'S-1-5-18': 'SYSTEM', 'S-1-5-32-544': 'Administrators', 'S-1-5-9': 'Enterprise Domain Controllers', 'S-1-3-0': 'CREATOR OWNER', 'S-1-5-10': 'SELF' };
const ADMIN_RIDS = { 498: 'Enterprise Read-only Domain Controllers', 500: 'Administrator', 502: 'krbtgt', 512: 'Domain Admins', 516: 'Domain Controllers', 517: 'Cert Publishers', 518: 'Schema Admins', 519: 'Enterprise Admins', 521: 'Read-only Domain Controllers', 526: 'Key Admins', 527: 'Enterprise Key Admins' };
const BROAD_SIDS = { 'S-1-1-0': 'Everyone', 'S-1-5-11': 'Authenticated Users', 'S-1-5-7': 'Anonymous Logon', 'S-1-5-4': 'Interactive', 'S-1-5-32-545': 'Users', 'S-1-5-32-546': 'Guests', 'S-1-5-32-554': 'Pre-Windows 2000 Compatible Access' };
const BROAD_RIDS = { 513: 'Domain Users', 514: 'Domain Guests', 515: 'Domain Computers' };
const ridOf = sid => { const m = /^S-1-5-21-\d+-\d+-\d+-(\d+)$/.exec(sid || ''); return m ? Number(m[1]) : null; };
export function principalClass(sid) {
  if (ADMIN_SIDS[sid] || ADMIN_RIDS[ridOf(sid)]) return 'admin';
  if (BROAD_SIDS[sid] || BROAD_RIDS[ridOf(sid)]) return 'broad';
  return 'other';
}
const principalName = p => p.name || ADMIN_SIDS[p.sid] || BROAD_SIDS[p.sid] || ADMIN_RIDS[ridOf(p.sid)] || BROAD_RIDS[ridOf(p.sid)] || p.sid || 'unknown';

// ---- Cleaning (known fields only, bounded; the envelope is data from a host script) ----
const str = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
const int = v => (v === null || v === undefined || v === '' || Number.isNaN(Number(v)) ? null : Number(v) | 0);
const list = (v, n = 200, max = 100) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]).map(x => str(x, n)).filter(Boolean).slice(0, max);
const oids = v => list(v, 100).filter(x => /^\d+(\.\d+)+$/.test(x));
// Windows PowerShell can send a one-item list as the item itself, so a lone object counts as a list of one.
const arr = v => (Array.isArray(v) ? v : v && typeof v === 'object' ? [v] : []);
const RIGHT = /^(GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty(:[\w-]{1,80})?|Enroll|AutoEnroll|AllExtendedRights|ManageCA|ManageCertificates|Auditor|Operator|Read)$/;
const cleanPrincipal = p => (p && typeof p === 'object' && (str(p.sid, 200) || str(p.name)) ? { sid: str(p.sid, 200), name: str(p.name, 200) } : null);
const cleanAces = v => arr(v).slice(0, 200).map(a => {
  const p = cleanPrincipal(a);
  if (!p) return null;
  const rights = list(a.rights, 100, 30).filter(r => RIGHT.test(r));
  return rights.length ? { ...p, type: a.type === 'Deny' ? 'Deny' : 'Allow', rights } : null;
}).filter(Boolean);

// msPKI-RA-Application-Policies of a version 3+ template holds its CNG settings as name`type`value triples, for example
// "msPKI-Asymmetric-Algorithm`PZPWSTR`ML-DSA:87`msPKI-Hash-Algorithm`PZPWSTR`NoHash`...". Only the two we use are kept.
export function templateCrypto(raw) {
  const parts = typeof raw === 'string' ? raw.slice(0, 2000).split('`') : [];
  const get = n => { const i = parts.indexOf(n); return i >= 0 && parts[i + 2] ? str(parts[i + 2], 40) : null; };
  return { keyAlgorithm: get('msPKI-Asymmetric-Algorithm'), hashAlgorithm: get('msPKI-Hash-Algorithm') };
}

export function cleanAdcs(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const templates = arr(raw.templates).slice(0, 500).map(t => {
    const name = str(t?.name, 200);
    if (!name) return null;
    return { name, displayName: str(t.displayName, 200) || name, oid: /^\d+(\.\d+)+$/.test(String(t.oid || '')) ? String(t.oid) : null, schemaVersion: int(t.schemaVersion), nameFlag: int(t.nameFlag), enrollmentFlag: int(t.enrollmentFlag),
      privateKeyFlag: int(t.privateKeyFlag), raSignature: int(t.raSignature), ekus: oids(t.ekus), appPolicies: oids(t.appPolicies),
      issuancePolicies: oids(t.issuancePolicies), owner: cleanPrincipal(t.owner), aces: cleanAces(t.aces),
      keySpec: int(t.keySpec), keyUsage: int(t.keyUsage), minKeySize: int(t.minKeySize), ...templateCrypto(t.raAppPolicies) };
  }).filter(Boolean);
  const app = a => (a && typeof a === 'object' && str(a.path, 200) ? {
    path: str(a.path, 200), site: str(a.site, 200), kind: ['webenrollment', 'ces'].includes(a.kind) ? a.kind : 'webenrollment',
    http: a.http === true, https: a.https === true, sslRequired: a.sslRequired === true,
    epa: ['None', 'Allow', 'Require', 'Unknown'].includes(a.epa) ? a.epa : 'None', providers: list(a.providers, 60, 10)
  } : null);
  const cas = arr(raw.cas).slice(0, 50).map(c => {
    const name = str(c?.name, 200);
    if (!name) return null;
    const local = c.local === true;
    return { name, dnsHostName: str(c.dnsHostName, 255), domain: str(c.domain, 255), published: list(c.published, 200, 500), local,
      editFlags: local ? int(c.editFlags) : null, interfaceFlags: local ? int(c.interfaceFlags) : null,
      disableExtensions: local ? oids(c.disableExtensions) : [], security: local ? cleanAces(c.security) : [], aces: cleanAces(c.aces), owner: cleanPrincipal(c.owner),
      web: local && c.web && typeof c.web === 'object' ? { installed: c.web.installed === true, apps: arr(c.web.apps).slice(0, 20).map(app).filter(Boolean) } : null,
      ntlm: local && c.ntlm && typeof c.ntlm === 'object' ? { restrictReceiving: int(c.ntlm.restrictReceiving), lmCompatibilityLevel: int(c.ntlm.lmCompatibilityLevel) } : null };
  }).filter(Boolean);
  const containers = arr(raw.containers).slice(0, 50).map(c => (str(c?.name) ? { name: str(c.name), owner: cleanPrincipal(c.owner), aces: cleanAces(c.aces) } : null)).filter(Boolean);
  const oidGroupLinks = arr(raw.oidGroupLinks).slice(0, 100)
    .map(o => (o && /^\d+(\.\d+)+$/.test(String(o.oid || '')) && str(o.group) ? { oid: String(o.oid), name: str(o.name), group: str(o.group) } : null)).filter(Boolean);
  const forest = raw.forest && typeof raw.forest === 'object' ? { name: str(raw.forest.name, 255), domains: list(raw.forest.domains, 255, 50) } : { name: null, domains: [] };
  const tg = raw.target && typeof raw.target === 'object' ? raw.target : null;
  const target = tg && str(tg.id, 64) ? { id: str(tg.id, 64), name: str(tg.name, 100), owner: str(tg.owner, 100), connect: ['local', 'network'].includes(tg.connect) ? tg.connect : 'hyperv', vm: str(tg.vm, 100), server: str(tg.server, 253) } : null;
  return { forest, templates, cas, containers, oidGroupLinks, collectedFrom: str(raw.collectedFrom, 100),
    issued: cleanIssued(raw.issued), health: cleanHealth(raw.health), pki: cleanPki(raw.pki), target, locksmith: cleanLocksmith(raw.locksmith) };
}

// A WriteProperty scoped to an extended right (not an attribute) writes nothing: Windows stores the stock Enroll and
// AutoEnroll permissions as ReadProperty|WriteProperty|ExtendedRight on the Certificate-Enrollment/-AutoEnrollment
// rights GUID. Only unscoped WriteProperty or one scoped to a real attribute counts as a write.
const NOT_A_WRITE = new Set(['writeproperty:certificate-enrollment', 'writeproperty:certificate-autoenrollment']);
const isWrite = r => !NOT_A_WRITE.has(String(r).toLowerCase());
const realWrites = aces => (aces || []).map(a => ({ ...a, rights: a.rights.filter(isWrite) }));

// ---- Template facts ----
const bit = (v, b) => ((Number(v) >>> 0) & b) !== 0;
export function templateFacts(t) {
  const ekus = [...new Set([...(t.ekus || []), ...(t.appPolicies || [])])];
  const allowed = r => (t.aces || []).filter(a => a.type === 'Allow' && a.rights.some(x => r.includes(x)));
  const enroll = allowed(['Enroll', 'AutoEnroll', 'AllExtendedRights', 'GenericAll']).map(a => ({ ...a, cls: principalClass(a.sid), label: principalName(a) }));
  const writeAces = realWrites(t.aces);
  const write = writeAces.filter(a => a.type === 'Allow' && a.rights.some(x => ['GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty'].includes(x) || /^WriteProperty:/.test(x)))
    .map(a => ({ ...a, rights: a.rights.filter(x => !['Enroll', 'AutoEnroll', 'AllExtendedRights'].includes(x)), cls: principalClass(a.sid), label: principalName(a) }));
  return {
    ekus,
    noEku: ekus.length === 0,
    clientAuth: ekus.length === 0 || ekus.some(e => AUTH_EKUS.includes(e)),
    anyPurpose: ekus.length === 0 || ekus.includes(EKU.any),
    requestAgent: ekus.includes(EKU.requestAgent),
    suppliesSubject: bit(t.nameFlag, FLAG.suppliesSubject) || bit(t.nameFlag, FLAG.suppliesSan),
    approval: bit(t.enrollmentFlag, FLAG.pendAll),
    signatures: (t.raSignature || 0) > 0,
    noSecurityExtension: bit(t.enrollmentFlag, FLAG.noSecurityExtension),
    exportable: bit(t.privateKeyFlag, FLAG.exportable),
    enroll: dedupe(enroll),
    write: dedupe(write)
  };
}
function dedupe(aces) {
  const m = new Map();
  for (const a of aces) { const k = a.sid || a.label; if (!m.has(k)) m.set(k, { sid: a.sid, label: a.label, cls: a.cls, rights: new Set() }); a.rights.forEach(r => m.get(k).rights.add(r)); }
  return [...m.values()].map(a => ({ ...a, rights: [...a.rights] }));
}
const notAdmin = ps => ps.filter(p => p.cls !== 'admin');
const names = ps => ps.map(p => p.label).join(', ');
// Severity for a path that a broad group (anyone) or only a named principal (review) can walk.
const bySpread = (ps, broad, other) => (ps.some(p => p.cls === 'broad') ? broad : other);

// ---- Findings ----
export function auditAdcs(data, { collectedAt = null, host = null, now = new Date() } = {}) {
  if (!data) return null;
  const findings = [];
  const publishedOn = new Map();
  for (const ca of data.cas) for (const t of ca.published) { if (!publishedOn.has(t.toLowerCase())) publishedOn.set(t.toLowerCase(), []); publishedOn.get(t.toLowerCase()).push(ca.name); }
  const add = f => findings.push({ mitre: MITRE, ...f, id: `${f.esc}|${f.objectType}|${f.object}`.toLowerCase() });
  const linked = new Map(data.oidGroupLinks.map(o => [o.oid, o]));

  const templates = data.templates.map(t => {
    const x = templateFacts(t);
    const cas = publishedOn.get(t.name.toLowerCase()) || [];
    const published = cas.length > 0;
    const tag = [];
    const open = !x.approval && !x.signatures;   // a request is issued at once, with no person or agent in the loop
    const enrollers = notAdmin(x.enroll);
    const where = published ? `published on ${cas.join(', ')}` : 'not published on any CA, so nobody can enroll today; publishing it opens the path';
    const sev = s => (published ? s : 'low');
    const base = { objectType: 'template', object: t.name, displayName: t.displayName, cas, published };
    const who = enrollers.length ? `Enroll: ${names(enrollers)}.` : '';
    if (x.suppliesSubject && x.clientAuth && open && enrollers.length) {
      tag.push('ESC1');
      add({ ...base, esc: 'ESC1', severity: sev(bySpread(enrollers, 'critical', 'high')), principals: names(enrollers),
        title: 'Requester chooses the name on an authentication certificate',
        detail: `${t.displayName}: the requester supplies the subject or SAN, the certificate can log on (${x.noEku ? 'no EKU, so any purpose' : 'client authentication EKU'}), and there is no manager approval or authorized signature. ${who} Any of them can request a certificate in the name of a domain admin and log on as that admin. Template ${where}.`,
        fix: `In the Certificate Templates console (certtmpl.msc), open ${t.displayName}: on Subject Name choose "Build from this Active Directory information"; if the requester must name the subject, tick "CA certificate manager approval" on Issuance Requirements instead. On Security, remove Enroll from ${names(enrollers)} and grant it only to the group that needs it. Validate with certipy find -vulnerable (no ESC1 for this template).`,
        reference: REF.cpo });
    }
    if (x.anyPurpose && open && enrollers.length) {
      tag.push('ESC2');
      add({ ...base, esc: 'ESC2', severity: sev(bySpread(enrollers, 'high', 'medium')), principals: names(enrollers),
        title: x.noEku ? 'Template with no EKU (subordinate CA style certificate)' : 'Any Purpose certificate',
        detail: `${t.displayName}: ${x.noEku ? 'no extended key usage, so the certificate is valid for every purpose and can even sign other certificates' : 'the Any Purpose EKU'}, issued at once with no approval. ${who} Template ${where}.`,
        fix: `In certtmpl.msc, open ${t.displayName} > Extensions > Application Policies and set only the EKUs the service needs (for example Server Authentication). Or require manager approval, and remove Enroll from ${names(enrollers)}.`,
        reference: REF.cpo });
    }
    if (x.requestAgent && open && enrollers.length) {
      tag.push('ESC3');
      add({ ...base, esc: 'ESC3', severity: sev(bySpread(enrollers, 'high', 'medium')), principals: names(enrollers),
        title: 'Enrollment agent certificate available to requesters',
        detail: `${t.displayName}: issues Certificate Request Agent certificates with no approval. ${who} An enrollment agent can request certificates on behalf of any user, including admins. Template ${where}.`,
        fix: `Limit Enroll on ${t.displayName} to the enrollment agent team, and on each CA set enrollment agent restrictions (certsrv.msc > CA properties > Enrollment Agents) to the templates and users they may enroll for.`,
        reference: REF.cpo });
    }
    const writers = notAdmin(x.write);
    const owner = t.owner && principalClass(t.owner.sid) !== 'admin' ? { label: principalName(t.owner), cls: principalClass(t.owner.sid) } : null;
    if (writers.length || owner) {
      tag.push('ESC4');
      const ps = [...writers, ...(owner ? [owner] : [])];
      add({ ...base, esc: 'ESC4', severity: published ? bySpread(ps, 'critical', 'high') : bySpread(ps, 'high', 'medium'), principals: names(ps),
        title: 'Non-admins can change the template',
        detail: `${t.displayName}: ${writers.length ? `${writers.map(w => `${w.label} (${w.rights.join(', ')})`).join('; ')} can edit it` : ''}${writers.length && owner ? '; ' : ''}${owner ? `owner is ${owner.label}` : ''}. Whoever can edit a template can turn it into an ESC1 template, enroll, and change it back.`,
        fix: `In certtmpl.msc, open ${t.displayName} > Security: remove Full Control, Write, and the write and owner rights from ${names(ps)}. Template owner and write rights belong to Enterprise Admins / PKI admins only. Validate: certipy find shows no ESC4.`,
        reference: REF.cpo });
    }
    if (x.noSecurityExtension && x.clientAuth && enrollers.length) {
      tag.push('ESC9');
      add({ ...base, esc: 'ESC9', severity: sev(bySpread(enrollers, 'medium', 'low')), principals: names(enrollers),
        title: 'Authentication template without the SID security extension',
        detail: `${t.displayName}: CT_FLAG_NO_SECURITY_EXTENSION is set, so certificates carry no requester SID and domain controllers fall back to weak name mapping. Exploitable while DCs are not in Full Enforcement (StrongCertificateBindingEnforcement = 2). ${who}`,
        fix: `Clear the flag: certutil -dstemplate ${t.name} msPKI-Enrollment-Flag -0x80000 (run by a PKI admin), and put every DC in Full Enforcement mode (KB5014754).`,
        reference: REF.binding });
    }
    if (x.suppliesSubject && (t.schemaVersion || 0) === 1 && open && enrollers.length && !tag.includes('ESC1')) {
      tag.push('ESC15');
      add({ ...base, esc: 'ESC15', severity: sev(bySpread(enrollers, 'high', 'medium')), principals: names(enrollers),
        title: 'Version 1 template where the requester supplies the subject (EKUwu)',
        detail: `${t.displayName}: schema version 1 and the requester supplies the subject. On a CA without the November 2024 update (CVE-2024-49019), a requester can add a client authentication application policy and log on as anyone. ${who} Template ${where}.`,
        fix: `Install the November 2024 (or later) cumulative update on every CA. Then duplicate ${t.displayName} as a version 2+ template with only the EKUs it needs, publish the copy, and unpublish the original.`,
        reference: REF.ekuwu });
    }
    const groupLinks = t.issuancePolicies.map(o => linked.get(o)).filter(Boolean);
    if (groupLinks.length && x.clientAuth && open && enrollers.length) {
      tag.push('ESC13');
      add({ ...base, esc: 'ESC13', severity: sev(bySpread(enrollers, 'high', 'medium')), principals: names(enrollers),
        title: 'Issuance policy linked to a group',
        detail: `${t.displayName}: its issuance polic${groupLinks.length > 1 ? 'ies are' : 'y is'} linked to ${groupLinks.map(g => g.group).join(', ')} (msDS-OIDToGroupLink). Logging on with the certificate adds that group to the token. ${who}`,
        fix: `Limit Enroll on ${t.displayName} to the people who should be in ${groupLinks.map(g => g.group).join(', ')}, and require manager approval.`,
        reference: REF.cpo });
    }
    if (x.exportable && x.clientAuth && enrollers.some(p => p.cls === 'broad')) {
      add({ ...base, esc: 'Key export', severity: 'low', principals: names(enrollers.filter(p => p.cls === 'broad')),
        title: 'Exportable private key on an authentication certificate',
        detail: `${t.displayName}: "Allow private key to be exported" is on, so a logon certificate can be copied off the computer with its key (pass-the-certificate).`,
        fix: `In certtmpl.msc, open ${t.displayName} > Request Handling and clear "Allow private key to be exported" (or use a KSP/TPM key).`,
        reference: REF.cpo });
    }
    return { name: t.name, displayName: t.displayName, schemaVersion: t.schemaVersion, published, cas,
      ekus: x.ekus, clientAuth: x.clientAuth, suppliesSubject: x.suppliesSubject, approval: x.approval, signatures: x.signatures,
      exportable: x.exportable, enroll: x.enroll.map(p => ({ label: p.label, cls: p.cls })), write: writers.map(p => ({ label: p.label, cls: p.cls, rights: p.rights })),
      esc: tag };
  });

  // ---- CA findings ----
  const controls = [];
  for (const ca of data.cas) {
    const base = { objectType: 'ca', object: ca.name, cas: [ca.name], published: true };
    // The CA's own computer account gets write rights on its own enrollment object at setup; whoever owns that host
    // already holds Manage CA, so it is not an escalation path.
    const host = String(ca.dnsHostName || '').split('.')[0].toLowerCase();
    const self = p => { const l = String(p.label || '').toLowerCase(); return !!host && (l === `${host}$` || l.endsWith(`\\${host}$`)); };
    const caWriters = dedupe(cleanTyped(realWrites(ca.aces), ['GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty'])).filter(p => p.cls !== 'admin' && !self(p));
    if (caWriters.length) add({ ...base, esc: 'ESC5', objectType: 'ca-object', severity: bySpread(caWriters, 'critical', 'high'), principals: names(caWriters),
      title: 'Non-admins can change the CA object in Active Directory',
      detail: `Enrollment service object of ${ca.name}: ${caWriters.map(w => `${w.label} (${w.rights.join(', ')})`).join('; ')}. Write access here lets someone publish any template on this CA.`,
      fix: 'ADSI Edit > Configuration > Services > Public Key Services > Enrollment Services > this CA > Properties > Security: remove the write rights from these principals.',
      reference: REF.cpo });
    if (!ca.local) continue;   // the CA's own settings are read only on the CA the collector runs on
    const caAdmins = dedupe(cleanTyped(ca.security, ['ManageCA', 'ManageCertificates'])).filter(p => p.cls !== 'admin');
    if (caAdmins.length) add({ ...base, esc: 'ESC7', severity: bySpread(caAdmins, 'critical', 'high'), principals: names(caAdmins),
      title: 'Non-admins hold CA manager rights',
      detail: `${ca.name}: ${caAdmins.map(w => `${w.label} (${w.rights.join(', ')})`).join('; ')}. Manage CA can switch on EDITF_ATTRIBUTESUBJECTALTNAME2 and publish templates; Issue and Manage Certificates can approve any pending request.`,
      fix: `certsrv.msc > ${ca.name} > Properties > Security: remove Manage CA and Issue and Manage Certificates from these principals; keep them for the PKI admin group only.`,
      reference: REF.cpo });
    if (ca.editFlags !== null && bit(ca.editFlags, CA_FLAG.sanAttribute)) add({ ...base, esc: 'ESC6', severity: 'critical', principals: 'anyone who can enroll',
      title: 'CA accepts a requester-chosen SAN on every template',
      detail: `${ca.name}: EDITF_ATTRIBUTESUBJECTALTNAME2 is on, so any request can add a SAN (for example an admin's UPN), on every published template.`,
      fix: 'On the CA: certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then net stop certsvc && net start certsvc (a change: plan it with the CA owner).',
      reference: REF.cpo });
    if (ca.interfaceFlags !== null && !bit(ca.interfaceFlags, CA_FLAG.enforceEncrypt)) add({ ...base, esc: 'ESC11', severity: 'high', principals: 'any relayed account',
      title: 'CA accepts unencrypted RPC certificate requests',
      detail: `${ca.name}: IF_ENFORCEENCRYPTICERTREQUEST is off, so NTLM can be relayed to the CA's RPC interface (ICertPassage) to get a certificate as the relayed account.`,
      fix: 'On the CA: certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, then restart certsvc.',
      reference: REF.cpo });
    if (ca.disableExtensions.includes(SID_EXTENSION)) add({ ...base, esc: 'ESC16', severity: 'high', principals: 'anyone who can enroll for logon',
      title: 'CA leaves the SID security extension out of every certificate',
      detail: `${ca.name}: the szOID_NTDS_CA_SECURITY_EXT extension (${SID_EXTENSION}) is in DisableExtensionList, so no certificate carries the requester SID and DCs fall back to weak mapping.`,
      fix: `On the CA: certutil -setreg policy\\DisableExtensionList -${SID_EXTENSION}, restart certsvc, and put DCs in Full Enforcement (KB5014754).`,
      reference: REF.binding });
    const web = ca.web;
    const apps = web ? web.apps : [];
    for (const a of apps) {
      const label = a.kind === 'ces' ? 'Certificate Enrollment Web Service' : 'Web enrollment (certsrv)';
      const httpOpen = a.http && !a.sslRequired;
      const ntlm = a.providers.some(p => /^NTLM$/i.test(p));
      if (httpOpen || (a.epa !== 'Require' && a.epa !== 'Unknown')) add({ ...base, esc: 'ESC8', objectType: 'endpoint', object: `${ca.name} ${a.path}`, severity: httpOpen || a.epa === 'None' ? 'high' : 'medium', principals: 'any relayed account',
        title: `${label} can be an NTLM relay target`,
        detail: `${a.site || ''}${a.path} on ${ca.dnsHostName || ca.name}: ${httpOpen ? 'answers over plain HTTP; ' : ''}Extended Protection for Authentication is ${a.epa}${ntlm ? '; NTLM is an enabled provider' : ''}. An attacker who coerces a DC to authenticate (PetitPotam, PrinterBug) can relay it here and get a DC certificate.`,
        fix: `KB5005413: in IIS Manager, ${a.path} > SSL Settings: Require SSL; Authentication > Windows Authentication > Advanced Settings: Extended Protection = Required; remove the HTTP binding if nothing else needs it; set Providers to Negotiate:Kerberos (no NTLM). If nobody uses web enrollment, remove the role service.`,
        reference: REF.kb });
    }
    controls.push(...caControls(ca));
  }

  // ---- PKI containers (ESC5) ----
  for (const c of data.containers) {
    const w = dedupe(cleanTyped(realWrites(c.aces), ['GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty'])).filter(p => p.cls !== 'admin');
    const owner = c.owner && principalClass(c.owner.sid) !== 'admin' ? [{ label: principalName(c.owner), cls: principalClass(c.owner.sid), rights: ['Owner'] }] : [];
    const ps = [...w, ...owner];
    if (ps.length) add({ esc: 'ESC5', objectType: 'container', object: c.name, cas: [], published: true, severity: bySpread(ps, 'critical', 'high'), principals: names(ps),
      title: 'Non-admins can change a PKI object in Active Directory',
      detail: `${c.name}: ${ps.map(p => `${p.label} (${p.rights.join(', ')})`).join('; ')}. Control of these objects means control of what the forest trusts (NTAuth) or which templates exist.`,
      fix: `ADSI Edit > Configuration partition > Services > Public Key Services > ${c.name} > Security: remove these rights; owner should be Enterprise Admins.`,
      reference: REF.cpo });
  }

  const order = s => SEVERITIES.indexOf(s);
  findings.sort((a, b) => order(a.severity) - order(b.severity) || a.esc.localeCompare(b.esc, 'en', { numeric: true }) || a.object.localeCompare(b.object));
  templates.sort((a, b) => b.esc.length - a.esc.length || Number(b.published) - Number(a.published) || a.name.localeCompare(b.name));
  const count = s => findings.filter(f => f.severity === s).length;
  const summary = { collectedAt, host, forest: data.forest.name, domains: data.forest.domains.length, cas: data.cas.length,
    critical: count('critical'), high: count('high'), medium: count('medium'), low: count('low'), findings: findings.length,
    templates: templates.length, published: templates.filter(t => t.published).length, riskyTemplates: templates.filter(t => t.esc.length && t.published).length,
    controlsPass: controls.filter(c => c.status === 'pass').length, controlsFail: controls.filter(c => c.status === 'fail').length,
    controlsWarn: controls.filter(c => c.status === 'warn').length, controls: controls.length };
  // Issued certificates review and CA health (item 1 and 2): same run, same forest.
  const tplRows = templates.map(t => ({ ...t, oid: data.templates.find(x => x.name === t.name)?.oid || null }));
  const issued = reviewIssued(data.issued, { templates: tplRows, forest: data.forest.name, now });
  const localCa = data.cas.find(c => c.local);
  const health = caHealth({ health: data.health, pki: data.pki, cas: data.cas, forest: data.forest.name, security: localCa?.security || [], now });
  health.checks.push(...pqcCaChecks({ health: data.health, hierarchy: health.hierarchy, templates: data.templates, localCa, forest: data.forest.name }));
  summary.issued = issued?.summary || null;
  summary.healthFail = health.checks.filter(c => c.status === 'fail').length;
  summary.healthWarn = health.checks.filter(c => c.status === 'warn').length;
  summary.healthPass = health.checks.filter(c => c.status === 'pass').length;
  return { summary, findings, templates, controls, cas: data.cas.map(c => ({ name: c.name, dnsHostName: c.dnsHostName, domain: c.domain, local: c.local, published: c.published.length })), forest: data.forest, collectedFrom: data.collectedFrom,
    target: data.target, issued, health, locksmith: locksmithCrossCheck(data.locksmith, findings) };
}
// ---- Several forests: one audit per forest (each from its own adcsaudit run), shown as one page ----
// runs: [{ data (cleanAdcs output), collectedAt, host }]. Every finding, template, control and CA is tagged with its
// forest. With more than one forest, finding ids carry the forest so the same template name in two forests stays apart.
export function auditAdcsForests(runs, now = new Date()) {
  const audits = (runs || []).filter(r => r && r.data).map(r => auditAdcs(r.data, { collectedAt: r.collectedAt, host: r.host, now }))
    .sort((a, b) => String(a.forest.name || a.collectedFrom || '').localeCompare(String(b.forest.name || b.collectedFrom || '')));
  if (!audits.length) return null;
  const many = audits.length > 1;
  const nameOf = a => a.forest.name || a.collectedFrom || 'unknown forest';
  const tagged = audits.map(a => {
    const forest = nameOf(a);
    return { ...a, forestName: forest,
      findings: a.findings.map(f => ({ ...f, forest, id: many ? `${forest}|${f.id}`.toLowerCase() : f.id })),
      templates: a.templates.map(t => ({ ...t, forest })),
      controls: a.controls.map(c => ({ ...c, forest, id: many ? `${forest}|${c.id}`.toLowerCase() : c.id })),
      cas: a.cas.map(c => ({ ...c, forest })),
      issued: a.issued ? { ...a.issued, findings: a.issued.findings.map(f => ({ ...f, forest, id: many ? `${forest}|${f.id}`.toLowerCase() : f.id })) } : null,
      health: { ...a.health, checks: a.health.checks.map(c => ({ ...c, forest, id: many ? `${forest}|${c.id}`.toLowerCase() : c.id })) },
      locksmith: a.locksmith ? { ...a.locksmith, forest, ca: a.target?.name || a.collectedFrom || null } : null };
  });
  const forests = tagged.map(a => ({ name: a.forestName, domains: a.forest.domains, collectedAt: a.summary.collectedAt, host: a.summary.host, collectedFrom: a.collectedFrom,
    cas: a.cas.map(c => c.name), critical: a.summary.critical, high: a.summary.high, target: a.target }));
  // Items 1 and 2 across forests: one list of reviewed certificates, one hierarchy per forest, one list of health checks.
  const review = {
    rows: tagged.flatMap(a => a.issued?.rows || []),
    findings: tagged.flatMap(a => a.issued?.findings || []),
    perCa: tagged.filter(a => a.issued).map(a => ({ ...a.issued.summary, forest: a.forestName, collectedAt: a.summary.collectedAt })),
    missing: tagged.filter(a => !a.issued).map(a => a.forestName)
  };
  const health = {
    forests: tagged.map(a => ({ forest: a.forestName, ca: a.health.ca, type: a.health.type || null, keyStorage: a.health.keyStorage || null, keyProvider: a.health.keyProvider || null,
      crlSchedule: a.health.crlSchedule || null, maxIssuedDays: a.health.maxIssuedDays ?? null, hierarchy: a.health.hierarchy, roles: a.health.roles, collectedAt: a.summary.collectedAt })),
    checks: tagged.flatMap(a => a.health.checks).filter((c, i, all) => all.findIndex(x => x.id === c.id) === i)
  };
  const SEVO = s => SEVERITIES.indexOf(s);
  review.findings.sort((a, b) => SEVO(a.severity) - SEVO(b.severity) || a.forest.localeCompare(b.forest) || a.title.localeCompare(b.title));
  const HO = { fail: 0, warn: 1, info: 2, pass: 3 };
  health.checks.sort((a, b) => HO[a.status] - HO[b.status] || SEVO(a.severity) - SEVO(b.severity) || a.forest.localeCompare(b.forest) || a.title.localeCompare(b.title));
  const reviewSummary = { certificates: review.rows.length, valid: review.rows.filter(r => r.valid).length, flagged: review.rows.filter(r => r.valid && r.flags.length).length,
    findings: review.findings.length, critical: review.findings.filter(f => f.severity === 'critical').length, high: review.findings.filter(f => f.severity === 'high').length,
    cas: review.perCa.length, logon: review.rows.filter(r => r.valid && r.auth).length };
  const healthSummary = { fail: health.checks.filter(c => c.status === 'fail').length, warn: health.checks.filter(c => c.status === 'warn').length, pass: health.checks.filter(c => c.status === 'pass').length,
    checks: health.checks.length, cas: health.forests.reduce((n, f) => n + f.hierarchy.length, 0),
    expiringSoon: health.forests.flatMap(f => f.hierarchy).filter(n => n.daysLeft !== null && n.daysLeft < 365).length };
  if (!many) {
    const one = tagged[0];
    return { ...one, forests, review, health, summary: { ...one.summary, review: reviewSummary, health: healthSummary }, targets: forests.map(f => f.target).filter(Boolean),
      locksmith: one.locksmith ? [one.locksmith] : [] };
  }
  const order = s => SEVERITIES.indexOf(s);
  // Two or more CAs in one forest: each run also reads the forest-wide objects (templates, containers), so keep one copy.
  const once = (list, key) => { const seen = new Set(); return list.filter(x => { const k = key(x); if (seen.has(k)) return false; seen.add(k); return true; }); };
  const findings = once(tagged.flatMap(a => a.findings), f => f.id)
    .sort((a, b) => order(a.severity) - order(b.severity) || a.esc.localeCompare(b.esc, 'en', { numeric: true }) || a.forest.localeCompare(b.forest) || a.object.localeCompare(b.object));
  const sum = k => tagged.reduce((n, a) => n + (Number(a.summary[k]) || 0), 0);
  // Forest-wide counts once per forest (the first run of each forest), not once per CA.
  const firstPerForest = tagged.filter((a, i) => tagged.findIndex(b => b.forestName === a.forestName) === i);
  const sumForests = k => firstPerForest.reduce((n, a) => n + (Number(a.summary[k]) || 0), 0);
  const templates = once(tagged.flatMap(a => a.templates), t => `${t.forest}|${t.name}`.toLowerCase());
  const controls = once(tagged.flatMap(a => a.controls), c => c.id);
  const cas = once(tagged.flatMap(a => a.cas), c => `${c.forest}|${c.name}`.toLowerCase());
  const sev = v => findings.filter(f => f.severity === v).length;
  const st = v => controls.filter(c => c.status === v).length;
  const times = tagged.map(a => a.summary.collectedAt).filter(Boolean).sort();
  const summary = { collectedAt: times[0] || null, newestAt: times[times.length - 1] || null, host: [...new Set(tagged.map(a => a.summary.host).filter(Boolean))].join(', ') || null,
    forest: [...new Set(forests.map(f => f.name))].join(', '), forests: new Set(forests.map(f => f.name)).size, domains: sumForests('domains'), cas: cas.length,
    critical: sev('critical'), high: sev('high'), medium: sev('medium'), low: sev('low'), findings: findings.length,
    templates: sumForests('templates'), published: sumForests('published'), riskyTemplates: sumForests('riskyTemplates'),
    controlsPass: st('pass'), controlsFail: st('fail'), controlsWarn: st('warn'), controls: controls.length };
  return { summary: { ...summary, review: reviewSummary, health: healthSummary }, findings, templates, controls, cas,
    forest: { name: summary.forest, domains: tagged.flatMap(a => a.forest.domains) }, forests, review, health, targets: forests.map(f => f.target).filter(Boolean),
    collectedFrom: tagged.map(a => a.collectedFrom).filter(Boolean).join(', ') || null, locksmith: tagged.map(a => a.locksmith).filter(Boolean) };
}
function cleanTyped(aces, rights) {
  return (aces || []).filter(a => a.type === 'Allow' && a.rights.some(r => rights.includes(r) || (rights.includes('WriteProperty') && /^WriteProperty:/.test(r))))
    .map(a => ({ ...a, cls: principalClass(a.sid), label: principalName(a), rights: a.rights.filter(r => rights.includes(r) || /^WriteProperty:/.test(r)) }));
}

// ---- KB5005413 and related CA controls: one row per check per CA (pass, warn, fail, na = not applicable) ----
export function caControls(ca) {
  const out = [];
  const c = (id, title, status, detail, fix, reference = REF.kb) => out.push({ id: `${id}|${ca.name}`.toLowerCase(), control: id, ca: ca.name, title, status, detail, fix, reference });
  const apps = ca.web ? ca.web.apps : null;
  if (apps === null) {
    c('kb-https', 'Enrollment over HTTPS only', 'unknown', 'IIS was not readable on the CA.', 'Run the collector on the CA as a local administrator.');
  } else if (!apps.length) {
    c('kb-https', 'Enrollment over HTTPS only', 'na', 'No web enrollment or enrollment web service on this CA: nothing to relay to over HTTP.', 'Nothing to do. Keep it that way unless someone needs web enrollment.');
  } else {
    const http = apps.filter(a => a.http && !a.sslRequired);
    c('kb-https', 'Enrollment over HTTPS only', http.length ? 'fail' : 'pass', http.length ? `Plain HTTP answers on ${http.map(a => a.path).join(', ')}.` : `${apps.map(a => a.path).join(', ')} require SSL.`,
      'IIS Manager > the enrollment application > SSL Settings > Require SSL, and remove the site\'s HTTP binding if nothing else uses it.');
    const epa = apps.filter(a => a.epa !== 'Require' && a.epa !== 'Unknown');
    const epaUnknown = apps.filter(a => a.epa === 'Unknown');
    c('kb-epa', 'Extended Protection for Authentication required', epa.length ? (epa.every(a => a.epa === 'Allow') ? 'warn' : 'fail') : epaUnknown.length ? 'unknown' : 'pass',
      epa.length ? epa.map(a => `${a.path}: ${a.epa}`).join('; ') : epaUnknown.length ? `Not readable from outside the CA on ${epaUnknown.map(a => a.path).join(', ')} (the audit checked IIS over HTTP only). Run the audit on the CA with -Local to read it.` : `Required on ${apps.map(a => a.path).join(', ')}.`,
      'IIS Manager > the enrollment application > Authentication > Windows Authentication > Advanced Settings > Extended Protection: Required.');
    const ntlm = apps.filter(a => a.providers.some(p => /^NTLM$/i.test(p)));
    c('kb-iis-ntlm', 'NTLM off on the enrollment endpoints', ntlm.length ? 'fail' : 'pass', ntlm.length ? `NTLM provider enabled on ${ntlm.map(a => a.path).join(', ')}.` : 'Only Negotiate/Kerberos providers.',
      'IIS Manager > Windows Authentication > Providers: keep Negotiate:Kerberos only (or set "Network security: Restrict NTLM: Incoming NTLM traffic" to Deny all on the CA).');
  }
  const n = ca.ntlm;
  if (!n) c('kb-ca-ntlm', 'Incoming NTLM restricted on the CA', 'unknown', 'The CA\'s NTLM settings were not readable.', 'Run the collector on the CA as a local administrator.');
  else {
    const r = n.restrictReceiving ?? 0;
    c('kb-ca-ntlm', 'Incoming NTLM restricted on the CA', r >= 1 ? 'pass' : 'fail', `RestrictReceivingNTLMTraffic = ${n.restrictReceiving ?? 'not set (allow all)'}.`,
      'Group Policy for the CA server: Network security: Restrict NTLM: Incoming NTLM traffic = Deny all accounts. Audit first (Audit Incoming NTLM Traffic) to find callers.');
    const lm = n.lmCompatibilityLevel ?? 3;
    c('ntlmv1', 'NTLMv1 and LM refused', lm >= 5 ? 'pass' : 'fail', `LmCompatibilityLevel = ${n.lmCompatibilityLevel ?? 'not set (3)'}; 5 refuses LM and NTLMv1.`,
      'Group Policy: Network security: LAN Manager authentication level = Send NTLMv2 response only. Refuse LM & NTLM. Audit NTLMv1 use first (event 4624 with Package Name NTLM V1).', REF.kb);
  }
  if (ca.interfaceFlags !== null) c('rpc-encrypt', 'RPC requests must be encrypted (ESC11)', bit(ca.interfaceFlags, CA_FLAG.enforceEncrypt) ? 'pass' : 'fail',
    `IF_ENFORCEENCRYPTICERTREQUEST is ${bit(ca.interfaceFlags, CA_FLAG.enforceEncrypt) ? 'on' : 'off'}.`, 'certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, restart certsvc.', REF.cpo);
  if (ca.editFlags !== null) c('san-flag', 'Requester-chosen SAN off (ESC6)', bit(ca.editFlags, CA_FLAG.sanAttribute) ? 'fail' : 'pass',
    `EDITF_ATTRIBUTESUBJECTALTNAME2 is ${bit(ca.editFlags, CA_FLAG.sanAttribute) ? 'on' : 'off'}.`, 'certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, restart certsvc.', REF.cpo);
  c('sid-ext', 'SID security extension issued (ESC16)', ca.disableExtensions.includes(SID_EXTENSION) ? 'fail' : 'pass',
    ca.disableExtensions.includes(SID_EXTENSION) ? 'Disabled in DisableExtensionList.' : 'Not disabled.', `certutil -setreg policy\\DisableExtensionList -${SID_EXTENSION}`, REF.binding);
  return out;
}

// ---- SOC 2 evidence: one self-describing record of the audit, with a SHA-256 over its canonical JSON ----
export function adcsEvidence(audit, now = new Date()) {
  const evidence = {
    title: 'AD CS hardening audit',
    control: 'Certificate services are configured against known attack paths (ESC1-ESC16) and NTLM relay (KB5005413)',
    exportedAt: now.toISOString(), collectedAt: audit?.summary?.collectedAt || null, collectedBy: audit?.summary?.host || null,
    forest: audit?.forest || null, forests: audit?.forests || [], cas: audit?.cas || [], summary: audit?.summary || null,
    method: 'Read-only: LDAP reads of the configuration partition and registry/IIS reads on the CA. Nothing was changed.',
    findings: (audit?.findings || []).map(f => ({ id: f.id, forest: f.forest || null, severity: f.severity, esc: f.esc, object: f.object, objectType: f.objectType, title: f.title, principals: f.principals, detail: f.detail, fix: f.fix, reference: f.reference, mitre: f.mitre })),
    controls: (audit?.controls || []).map(c => ({ id: c.id, forest: c.forest || null, ca: c.ca, title: c.title, status: c.status, detail: c.detail })),
    templates: (audit?.templates || []).map(t => ({ name: t.name, forest: t.forest || null, published: t.published, cas: t.cas, esc: t.esc, enroll: t.enroll.map(p => p.label) }))
  };
  const body = JSON.stringify(evidence);
  return { sha256: createHash('sha256').update(body).digest('hex'), hashOf: 'JSON.stringify(evidence), UTF-8', evidence };
}
const csvCell = v => { const s = v === null || v === undefined ? '' : String(v); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${s.replace(/^([=+\-@])/, "'$1").replace(/"/g, '""')}"` : s; };
export function adcsEvidenceCsv(audit, now = new Date()) {
  const rows = [['record', 'severity_or_status', 'check', 'forest', 'object', 'title', 'principals', 'detail', 'fix', 'reference']];
  for (const f of audit?.findings || []) rows.push(['finding', f.severity, f.esc, f.forest || audit?.forest?.name || '', f.object, f.title, f.principals, f.detail, f.fix, f.reference]);
  for (const c of audit?.controls || []) rows.push(['control', c.status, c.control, c.forest || audit?.forest?.name || '', c.ca, c.title, '', c.detail, c.fix, c.reference]);
  const body = rows.map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
  const sha = createHash('sha256').update(body).digest('hex');
  return `# AD CS hardening audit evidence, exported ${now.toISOString()}, collected ${audit?.summary?.collectedAt || 'never'}; sha256 of the lines below: ${sha}\r\n${body}`;
}
