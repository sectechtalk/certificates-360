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
  // Read over the network: IIS checked by HTTP only, so Extended Protection is Unknown: no ESC8 unless plain HTTP answers.
  const net = run([], [goodCa({ web: { installed: true, source: 'http', apps: [{ path: '/CertSrv', kind: 'webenrollment', http: false, https: true, sslRequired: true, epa: 'Unknown', providers: ['Negotiate'] }] } })]);
  assert.equal(net.controls.find(c => c.control === 'kb-epa').status, 'unknown');
  assert.ok(!net.findings.some(f => f.esc === 'ESC8'));
  const netHttp = run([], [goodCa({ web: { installed: true, apps: [{ path: '/CertSrv', kind: 'webenrollment', http: true, https: true, sslRequired: false, epa: 'Unknown', providers: ['Negotiate', 'NTLM'] }] } })]);
  assert.ok(netHttp.findings.some(f => f.esc === 'ESC8' && f.severity === 'high'));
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
  const code = ps.replace(/<#[\s\S]*?#>/g, '').split('\n').filter(l => !/^\s*#/.test(l)).join('\n')
    // The only deletes allowed: c360's own Locksmith temp folder on the CA and a failed Locksmith download on the host.
    .replace(/Remove-Item -LiteralPath \$dir -Recurse -Force -ErrorAction SilentlyContinue/g, '').replace(/Remove-Item -LiteralPath \$tmp -Force/g, '');
  assert.match(code, /\$dir = Join-Path \(\[IO\.Path\]::GetTempPath\(\)\) \('c360-locksmith-' \+ \[guid\]::NewGuid/);
  for (const bad of [/CommitChanges/, /\.Put\(/, /Set-ItemProperty/, /New-ItemProperty/, /Remove-Item/, /-setreg/i, /appcmd[^\n]*\b(set|add|delete)\b/i,
    /Set-ADObject/, /Enter-PSSession/, /-ComputerName/, /Enable-PSRemoting/, /Restart-Service/, /Stop-Service/, /Start-VM/, /Get-Secret[^\n]*\|\s*Write/])
    assert.doesNotMatch(code, bad, `collector must not ${bad}`);
  assert.match(code, /Invoke-Command -VMName \$T\.vm -Credential \$cred -ScriptBlock \$audit/);
  assert.match(code, /Get-Secret -Vault \$Vault -Name \$T\.secret/);
  // the CA database is opened through the read-only view interface only
  assert.match(code, /CertificateAuthority\.View/);
  assert.doesNotMatch(code, /CertificateAuthority\.Admin|ResubmitRequest|RevokeCertificate|DenyRequest|ImportCertificate|SetCertificateExtension/);
});

test('several forests: newest run per forest, every forest shown, same template name kept apart, evidence carries the forest', () => {
  const env = (at, forest, host, templates) => ({ schema: 'c360.envelope/1', collector: 'adcsaudit', host, ...(forest === 'contoso.example' ? {} : { scope: 'CA02' }), collectedAt: at, certificates: [], keys: [],
    adcs: { forest: { name: forest, domains: [forest] }, collectedFrom: `CA-${forest}`, templates, cas: [goodCa({ name: `${forest} CA`, published: templates.map(t => t.name) })] } });
  const inv = buildInventory([
    env('2026-11-24T00:00:00Z', 'contoso.example', 'HOST01', []),
    env('2026-11-25T00:00:00Z', 'contoso.example', 'HOST01', [tpl('User', { nameFlag: 1, aces: [DA, DU] })]),
    env('2026-11-25T01:00:00Z', 'fabrikam.example', 'HOST01', [tpl('User', { nameFlag: 1, aces: [DA, DU] }), tpl('Web', { ekus: [SERVER] })])
  ]);
  const a = inv.adcs;
  assert.equal(a.forests.length, 2);
  assert.deepEqual(a.forests.map(f => f.name), ['contoso.example', 'fabrikam.example']);
  assert.equal(inv.summary.adcs.forests, 2);
  assert.equal(inv.summary.adcs.critical, 2);
  assert.equal(inv.summary.adcs.cas, 2);
  assert.equal(inv.summary.adcs.templates, 3);
  const esc1 = a.findings.filter(f => f.esc === 'ESC1');
  assert.deepEqual(esc1.map(f => f.forest).sort(), ['contoso.example', 'fabrikam.example']);
  assert.equal(new Set(a.findings.map(f => f.id)).size, a.findings.length, 'finding ids stay unique across forests');
  assert.equal(new Set(a.controls.map(c => c.id)).size, a.controls.length, 'control ids stay unique across forests');
  assert.ok(a.templates.every(t => t.forest));
  const e = adcsEvidence(a, new Date('2026-11-25T02:00:00Z'));
  assert.equal(e.evidence.forests.length, 2);
  assert.ok(e.evidence.findings.every(f => f.forest));
  const csv = adcsEvidenceCsv(a, new Date('2026-11-25T02:00:00Z'));
  assert.match(csv.split('\r\n')[1], /^record,severity_or_status,check,forest,object,/);
  assert.match(csv, /finding,critical,ESC1,fabrikam\.example,User,/);
});

test('one forest: the page data keeps its single-forest shape (forest tagged, ids unchanged)', () => {
  const a = run([tpl('VPN', { nameFlag: 1, aces: [DA, DU] })]);
  assert.equal(a.findings[0].id, 'esc1|template|vpn');
  const inv = buildInventory([{ schema: 'c360.envelope/1', collector: 'adcsaudit', host: 'H', collectedAt: '2026-11-25T00:00:00Z', certificates: [], keys: [],
    adcs: { forest: { name: 'contoso.example' }, templates: [tpl('VPN', { nameFlag: 1, aces: [DA, DU] })], cas: [goodCa({ published: ['VPN'] })] } }]);
  assert.equal(inv.adcs.forests.length, 1);
  assert.equal(inv.adcs.findings[0].id, 'esc1|template|vpn');
  assert.equal(inv.adcs.findings[0].forest, 'contoso.example');
  assert.equal(inv.summary.adcs.forest, 'contoso.example');
});

test('the collector audits extra forests from C360_ADCS_TARGETS, one inbox file per CA VM, PSCredential secrets accepted', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  assert.match(ps, /C360_ADCS_TARGETS/);
  assert.match(ps, /\$secret -is \[pscredential\]/);
  assert.match(ps, /Write-C360Envelope -Envelope \$envelope -Inbox \$Inbox -Suffix \$T\.id/);
  const mod = readFileSync(new URL('../collectors/C360.Collector.psm1', import.meta.url), 'utf8');
  assert.match(mod, /'\{0\}-\{1\}-\{2\}\.json' -f \$Envelope\.collector, \$Envelope\.host, \$safe/);
});

test('stock Enroll ACE (WriteProperty scoped to Certificate-Enrollment) is not ESC4; a real attribute write still is', () => {
  const stock = ace('CONTOSO\\Domain Users', sid(513), 'WriteProperty:Certificate-Enrollment', 'Enroll');
  const a = run([tpl('User', { ekus: [CLIENT], aces: [DA, stock] }), tpl('Machine', { aces: [DA, ace('CONTOSO\\Domain Computers', sid(515), 'WriteProperty:Certificate-AutoEnrollment', 'AutoEnroll', 'Enroll')] })]);
  assert.deepEqual(a.findings.filter(f => f.esc === 'ESC4'), []);
  assert.deepEqual(a.templates.find(t => t.name === 'User').write, []);
  const b = run([tpl('User', { aces: [DA, ace('CONTOSO\\Domain Users', sid(513), 'WriteProperty:msPKI-Certificate-Name-Flag', 'Enroll')] })]);
  assert.deepEqual(escs(b).filter(e => e.startsWith('ESC4')), ['ESC4:User:critical']);
});

test('the CA computer account on its own enrollment object is not ESC5; another computer account is', () => {
  const own = ace('CONTOSO\\CA01$', sid(1105), 'GenericWrite', 'WriteDacl', 'WriteOwner');
  const other = ace('CONTOSO\\WEB01$', sid(1106), 'GenericWrite');
  assert.deepEqual(run([], [goodCa({ aces: [DA, own] })]).findings.filter(f => f.esc === 'ESC5'), []);
  assert.equal(run([], [goodCa({ aces: [DA, own, other] })]).findings.filter(f => f.esc === 'ESC5')[0].principals, 'CONTOSO\\WEB01$');
});

test('two CAs in one forest: both CAs kept, forest-wide findings and templates counted once, ML-DSA OIDs named', () => {
  const env = (at, from, caName, templates) => ({ schema: 'c360.envelope/1', collector: 'adcsaudit', host: 'HOST01', scope: from, collectedAt: at, certificates: [], keys: [],
    adcs: { forest: { name: 'contoso.example', domains: ['contoso.example'] }, collectedFrom: from, templates,
      cas: [goodCa({ name: 'Contoso CA', local: from === 'CA01', published: ['User'] }), goodCa({ name: 'Contoso PQC CA', dnsHostName: 'pqca01.contoso.example', local: from === 'PQCA01', published: ['PQC Web'] })],
      pki: [{ subject: 'CN=Contoso PQC Root', issuer: 'CN=Contoso PQC Root', thumbprint: 'AB'.repeat(20), notBefore: '2026-12-03T00:00:00Z', notAfter: '2046-12-03T00:00:00Z',
        keyAlgorithm: '2.16.840.1.101.3.4.3.19', keySize: 20736, signatureAlgorithm: '2.16.840.1.101.3.4.3.19', where: ['root'] }] } });
  const templates = [tpl('User', { nameFlag: 1, aces: [DA, DU] }), tpl('PQC Web', { ekus: [SERVER] })];
  const inv = buildInventory([env('2026-12-04T00:00:00Z', 'CA01', 'Contoso CA', templates), env('2026-12-04T00:05:00Z', 'PQCA01', 'Contoso PQC CA', templates)]);
  const a = inv.adcs;
  assert.equal(a.forests.length, 2, 'one entry per CA server');
  assert.deepEqual(a.forests.map(f => f.collectedFrom).sort(), ['CA01', 'PQCA01']);
  assert.equal(inv.summary.adcs.forests, 1, 'still one forest');
  assert.equal(inv.summary.adcs.cas, 2);
  assert.equal(inv.summary.adcs.templates, 2, 'templates counted once');
  assert.equal(a.findings.filter(f => f.esc === 'ESC1').length, 1, 'forest-wide finding shown once');
  assert.equal(new Set(a.findings.map(f => f.id)).size, a.findings.length);
  assert.equal(new Set(a.controls.map(c => c.id)).size, a.controls.length);
  const pq = a.health.forests.flatMap(f => f.hierarchy).find(n => /PQC Root/.test(n.name || ''));
  assert.equal(pq?.keyAlgorithm, 'ML-DSA-87');
});
