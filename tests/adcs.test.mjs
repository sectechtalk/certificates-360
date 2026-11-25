// AD CS hardening audit: ESC findings from template and CA facts, the KB5005413 checklist, SOC 2 evidence, and the
// read-only collector script.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { cleanAdcs, auditAdcs, principalClass, templateFacts, adcsEvidence, adcsEvidenceCsv } from '../server/adcs.mjs';
import { buildInventory, validateEnvelope } from '../server/model.mjs';

const D = 'S-1-5-21-1111111111-2222222222-3333333333', sid = r => `${D}-${r}`;
const ace = (name, s, ...rights) => ({ name, sid: s, type: 'Allow', rights });
const DU = ace('CONTOSO\\Domain Users', sid(513), 'Enroll'), DA = ace('CONTOSO\\Domain Admins', sid(512), 'GenericAll');
const CLIENT = '1.3.6.1.5.5.7.3.2', SERVER = '1.3.6.1.5.5.7.3.1';
const tpl = (name, o = {}) => ({ name, displayName: name, schemaVersion: 2, nameFlag: 0, enrollmentFlag: 0, raSignature: 0, ekus: [CLIENT], owner: { sid: sid(519) }, aces: [DA], ...o });
const goodCa = (o = {}) => ({ name: 'Contoso CA', dnsHostName: 'ca01.contoso.example', local: true, published: [], editFlags: 0x11014e, interfaceFlags: 0x641, disableExtensions: [],
  security: [ace('BUILTIN\\Administrators', 'S-1-5-32-544', 'ManageCA', 'ManageCertificates'), ace('Authenticated Users', 'S-1-5-11', 'Enroll')], aces: [DA],
  web: { installed: false, apps: [] }, ntlm: { restrictReceiving: 2, lmCompatibilityLevel: 5 }, ...o });
const run = (templates, cas = [goodCa({ published: templates.map(t => t.name) })], extra = {}) => auditAdcs(cleanAdcs({ forest: { name: 'contoso.example', domains: ['contoso.example'] }, templates, cas, ...extra }));
const escs = a => a.findings.map(f => `${f.esc}:${f.object}:${f.severity}`);

test('principal classes: admins expected, broad groups mean anyone, named groups need review', () => {
  assert.equal(principalClass(sid(512)), 'admin');
  assert.equal(principalClass('S-1-5-32-544'), 'admin');
  assert.equal(principalClass(sid(513)), 'broad');
  assert.equal(principalClass('S-1-5-11'), 'broad');
  assert.equal(principalClass(sid(515)), 'broad');
  assert.equal(principalClass(sid(1105)), 'other');
});

test('ESC1: requester names an authentication certificate, no approval, open to Domain Users = critical', () => {
  const a = run([tpl('VPN', { nameFlag: 1, aces: [DA, DU] })]);
  assert.deepEqual(escs(a), ['ESC1:VPN:critical']);
  assert.match(a.findings[0].principals, /Domain Users/);
  assert.match(a.findings[0].fix, /Build from this Active Directory information/);
  assert.equal(a.findings[0].mitre, 'T1649 Steal or Forge Authentication Certificates');
  assert.deepEqual(a.templates[0].esc, ['ESC1']);
  // AD returns flags as signed 32-bit numbers: a negative value with the bit set still counts.
  assert.ok(templateFacts({ nameFlag: -2147483647, ekus: [] }).suppliesSubject);
});

test('ESC1 is closed by manager approval, an authorized signature, a server-only EKU, or admin-only enrollment', () => {
  assert.deepEqual(escs(run([tpl('A', { nameFlag: 1, enrollmentFlag: 2, aces: [DA, DU] })])), []);
  assert.deepEqual(escs(run([tpl('B', { nameFlag: 1, raSignature: 1, aces: [DA, DU] })])), []);
  assert.deepEqual(escs(run([tpl('C', { nameFlag: 1, ekus: [SERVER], aces: [DA, DU] })])), []);
  assert.deepEqual(escs(run([tpl('D', { nameFlag: 1 })])), []);
});

test('a named group is high (review it); an unpublished template is low (latent)', () => {
  assert.deepEqual(escs(run([tpl('VPN', { nameFlag: 1, aces: [DA, ace('CONTOSO\\VPN Users', sid(1200), 'Enroll')] })])), ['ESC1:VPN:high']);
  const a = run([tpl('Old', { nameFlag: 1, aces: [DA, DU] })], [goodCa()]);
  assert.deepEqual(escs(a), ['ESC1:Old:low']);
  assert.equal(a.findings[0].published, false);
});

test('ESC2 (no EKU / Any Purpose), ESC3 (request agent), ESC4 (non-admin can edit), ESC9, ESC13, ESC15', () => {
  assert.deepEqual(escs(run([tpl('Any', { ekus: [], aces: [DA, DU] })])), ['ESC2:Any:high']);
  assert.deepEqual(escs(run([tpl('Agent', { ekus: ['1.3.6.1.4.1.311.20.2.1'], aces: [DA, DU] })])), ['ESC3:Agent:high']);
  assert.deepEqual(escs(run([tpl('Wks', { aces: [DA, ace('CONTOSO\\Helpdesk', sid(1107), 'GenericWrite')] })])), ['ESC4:Wks:high']);
  assert.deepEqual(escs(run([tpl('Wks', { aces: [DA, ace('Authenticated Users', 'S-1-5-11', 'WriteProperty:pKIExtendedKeyUsage')] })])), ['ESC4:Wks:critical']);
  assert.deepEqual(escs(run([tpl('Own', { owner: { sid: sid(513), name: 'CONTOSO\\Domain Users' } })])), ['ESC4:Own:critical']);
  assert.deepEqual(escs(run([tpl('NoExt', { enrollmentFlag: 0x80000, aces: [DA, DU] })])), ['ESC9:NoExt:medium']);
  assert.deepEqual(escs(run([tpl('V1', { schemaVersion: 1, nameFlag: 1, ekus: [SERVER], aces: [DA, DU] })])), ['ESC15:V1:high']);
  const linked = run([tpl('Pol', { issuancePolicies: ['1.3.6.1.4.1.311.21.8.1.2'], aces: [DA, DU] })], undefined,
    { oidGroupLinks: [{ oid: '1.3.6.1.4.1.311.21.8.1.2', name: 'High assurance', group: 'Tier0 Admins' }] });
  assert.deepEqual(escs(linked), ['ESC13:Pol:high']);
  assert.match(linked.findings[0].detail, /Tier0 Admins/);
});

test('CA findings: ESC6, ESC7, ESC8, ESC11, ESC16 and ESC5 on the CA object and PKI containers', () => {
  const ca = goodCa({ editFlags: 0x11014e | 0x40000, interfaceFlags: 0x441, disableExtensions: ['1.3.6.1.4.1.311.25.2'],
    security: [ace('CONTOSO\\PKI Operators', sid(1110), 'ManageCertificates'), ace('Authenticated Users', 'S-1-5-11', 'Enroll')],
    aces: [DA, ace('CONTOSO\\Domain Computers', sid(515), 'WriteDacl')],
    web: { installed: true, apps: [{ path: '/CertSrv', site: 'Default Web Site', kind: 'webenrollment', http: true, https: true, sslRequired: false, epa: 'None', providers: ['Negotiate', 'NTLM'] }] } });
  const a = run([], [ca], { containers: [{ name: 'NTAuthCertificates', owner: { sid: sid(519) }, aces: [ace('CONTOSO\\Helpdesk', sid(1107), 'GenericAll')] }] });
  assert.deepEqual(escs(a).sort(), ['ESC11:Contoso CA:high', 'ESC16:Contoso CA:high', 'ESC5:Contoso CA:critical', 'ESC5:NTAuthCertificates:high',
    'ESC6:Contoso CA:critical', 'ESC7:Contoso CA:high', 'ESC8:Contoso CA /CertSrv:high'].sort());
  // Enroll on the CA itself is normal and never an ESC7.
  assert.ok(!a.findings.some(f => f.esc === 'ESC7' && /Authenticated Users/.test(f.principals)));
});

test('KB5005413 checklist: all pass on a hardened CA, the right rows fail on an exposed one, not applicable without web enrollment', () => {
  const ok = run([], [goodCa({ web: { installed: true, apps: [{ path: '/CertSrv', site: 'Default Web Site', kind: 'webenrollment', http: false, https: true, sslRequired: true, epa: 'Require', providers: ['Negotiate:Kerberos'] }] } })]);
  assert.deepEqual(ok.controls.filter(c => c.status !== 'pass').map(c => c.control), []);
  assert.equal(ok.findings.length, 0);
  const none = run([], [goodCa()]);
  assert.equal(none.controls.find(c => c.control === 'kb-https').status, 'na');
  const bad = run([], [goodCa({ interfaceFlags: 0, ntlm: { restrictReceiving: null, lmCompatibilityLevel: null },
    web: { installed: true, apps: [{ path: '/CertSrv', kind: 'webenrollment', http: true, https: true, sslRequired: false, epa: 'Allow', providers: ['NTLM'] }] } })]);
  const st = Object.fromEntries(bad.controls.map(c => [c.control, c.status]));
  assert.deepEqual(st, { 'kb-https': 'fail', 'kb-epa': 'warn', 'kb-iis-ntlm': 'fail', 'kb-ca-ntlm': 'fail', ntlmv1: 'fail', 'rpc-encrypt': 'fail', 'san-flag': 'pass', 'sid-ext': 'pass' });
  // A CA seen only in Active Directory (another domain) gets no registry checks: they are not guessed.
  const remote = run([], [goodCa({ local: false })]);
  assert.equal(remote.controls.length, 0);
});

test('cleaning: unknown rights and junk dropped, a lone object from Windows PowerShell counts as a list of one', () => {
  const c = cleanAdcs({ templates: { name: 'Solo', ekus: CLIENT, aces: { sid: sid(513), name: 'DU', rights: ['Enroll', 'rm -rf'] } }, cas: [{ name: 'X', local: false, editFlags: 0x40000 }] });
  assert.equal(c.templates.length, 1);
  assert.deepEqual(c.templates[0].ekus, [CLIENT]);
  assert.deepEqual(c.templates[0].aces[0].rights, ['Enroll']);
  assert.equal(c.cas[0].editFlags, null, 'registry values are only trusted for the CA the audit ran on');
  assert.equal(cleanAdcs(null), null);
});

test('SOC 2 evidence: JSON carries a SHA-256 that verifies; CSV hashes its rows and defuses spreadsheet formulas', () => {
  const a = run([tpl('VPN', { nameFlag: 1, aces: [DA, ace('=HYPERLINK("x")', sid(1300), 'Enroll')] })]);
  const now = new Date('2026-11-25T00:00:00Z');
  const e = adcsEvidence(a, now);
  assert.equal(e.sha256, createHash('sha256').update(JSON.stringify(e.evidence)).digest('hex'));
  assert.equal(e.evidence.findings[0].esc, 'ESC1');
  assert.equal(e.evidence.exportedAt, now.toISOString());
  const csv = adcsEvidenceCsv(a, now);
  const [first, ...rest] = csv.split('\r\n');
  assert.equal(first.match(/sha256 of the lines below: ([0-9a-f]{64})/)[1], createHash('sha256').update(rest.join('\r\n')).digest('hex'));
  assert.doesNotMatch(csv, /,=HYPERLINK/);
  assert.match(csv, /'=HYPERLINK/);
});

test('inventory: the newest adcsaudit envelope becomes inv.adcs and summary.adcs; adcs must be an object', () => {
  const env = (at, templates) => ({ schema: 'c360.envelope/1', collector: 'adcsaudit', host: 'HOST01', collectedAt: at, certificates: [], keys: [],
    adcs: { forest: { name: 'contoso.example' }, templates, cas: [goodCa({ published: templates.map(t => t.name) })] } });
  const inv = buildInventory([env('2026-11-24T00:00:00Z', []), { ...env('2026-11-25T00:00:00Z', [tpl('VPN', { nameFlag: 1, aces: [DA, DU] })]), host: 'HOST02' }]);
  assert.equal(inv.summary.adcs.critical, 1);
  assert.equal(inv.summary.adcs.host, 'HOST02');
  assert.equal(inv.adcs.findings[0].esc, 'ESC1');
  assert.equal(inv.collectors.find(c => c.host === 'HOST02').templates, 1);
  assert.equal(buildInventory([]).adcs, null);
  assert.deepEqual(validateEnvelope({ ...env('2026-11-25T00:00:00Z', []), adcs: [] }), ['adcs must be an object']);
});

test('the collector script only reads: no AD writes, no registry or IIS changes, no remoting, PowerShell Direct only', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  const code = ps.replace(/<#[\s\S]*?#>/g, '').split('\n').filter(l => !/^\s*#/.test(l)).join('\n');
  for (const bad of [/CommitChanges/, /\.Put\(/, /Set-ItemProperty/, /New-ItemProperty/, /Remove-Item/, /-setreg/i, /appcmd[^\n]*\b(set|add|delete)\b/i,
    /Set-ADObject/, /Enter-PSSession/, /-ComputerName/, /Enable-PSRemoting/, /Restart-Service/, /Stop-Service/, /Start-VM/, /Get-Secret[^\n]*\|\s*Write/])
    assert.doesNotMatch(code, bad, `collector must not ${bad}`);
  assert.match(code, /Invoke-Command -VMName \$VMName -Credential \$cred/);
  assert.match(code, /Get-Secret -Vault \$Vault -Name \$AdminSecret/);
});
