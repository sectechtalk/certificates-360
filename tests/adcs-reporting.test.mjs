// AD CS audit reporting: issued certificates review (item 1), CA hierarchy and health (item 2), findings tracker and
// SOC 2 audit report (item 3), and the AD CS targets list that points the audit at any CA.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { buildInventory } from '../server/model.mjs';
import { reviewIssued, caHealth, keyStorage, cleanIssued, cleanHealth } from '../server/adcs-ca.mjs';
import { syncTracker, trackerCandidates, createAdcsTracker, evidenceFiles, zip, crc32, auditReportHtml } from '../server/adcs-tracker.mjs';
import { createAdcsTargets, cleanTarget } from '../server/adcs-targets.mjs';
import { createApp } from '../server/index.mjs';

const D = 'S-1-5-21-1111111111-2222222222-3333333333', sid = r => `${D}-${r}`;
const ace = (name, s, ...rights) => ({ name, sid: s, type: 'Allow', rights });
const DU = ace('CONTOSO\\Domain Users', sid(513), 'Enroll'), DA = ace('CONTOSO\\Domain Admins', sid(512), 'GenericAll');
const CLIENT = '1.3.6.1.5.5.7.3.2', SERVER = '1.3.6.1.5.5.7.3.1';
const tpl = (name, o = {}) => ({ name, displayName: name, schemaVersion: 2, nameFlag: 0, enrollmentFlag: 0, raSignature: 0, ekus: [CLIENT], owner: { sid: sid(519) }, aces: [DA], ...o });
const NOW = new Date('2026-11-25T12:00:00Z');
const row = (id, o = {}) => ({ id, requester: 'CONTOSO\\jdoe', caller: 'CONTOSO\\jdoe', template: 'User', subject: 'CN=John Doe', serial: '1A2B', thumbprint: 'AB' + id,
  notBefore: '2026-11-01T00:00:00Z', notAfter: '2027-11-01T00:00:00Z', sans: ['Other Name:Principal Name=jdoe@contoso.example'], ekus: [CLIENT], ekuPresent: true, sidExtension: true, sanAttribute: '', ...o });
const cert = (cn, issuer, notAfter, where, o = {}) => ({ subject: `CN=${cn}, DC=contoso, DC=example`, issuer: `CN=${issuer}, DC=contoso, DC=example`, thumbprint: createHash('sha1').update(cn + notAfter).digest('hex').toUpperCase(),
  notBefore: '2025-01-01T00:00:00Z', notAfter, keyAlgorithm: 'RSA', keySize: 4096, signatureAlgorithm: 'sha256RSA', where, ...o });
const ROOT = cert('Contoso Root CA', 'Contoso Root CA', '2046-01-01T00:00:00Z', ['root']);
const ISSUING = cert('Contoso CA', 'Contoso Root CA', '2036-01-01T00:00:00Z', ['enrollment:Contoso CA', 'ntauth', 'aia']);
const health = (o = {}) => ({ ca: 'Contoso CA', caType: 1, roleSeparation: 0, auditFilter: 127, validityPeriod: 'Years', validityUnits: 2, crlPeriod: 'Weeks', crlUnits: 1, deltaPeriod: 'Days', deltaUnits: 1,
  keyProvider: 'Microsoft Software Key Storage Provider', keyAlgorithm: 'RSA', hashAlgorithm: 'SHA256', osAudit: 'Success and Failure',
  caCerts: [{ ...ISSUING, current: true, where: [] }],
  crlFiles: [{ name: 'Contoso CA.crl', thisUpdate: '2026-11-24T00:00:00Z', nextUpdate: '2026-12-01T12:00:00Z', delta: false }],
  urls: [{ url: 'http://pki.contoso.example/pki/Contoso%20Root%20CA.crl', kind: 'crl', from: 'CA certificate', ok: true, status: '200', thisUpdate: '2026-01-01T00:00:00Z', nextUpdate: '2027-01-01T00:00:00Z' },
    { url: 'http://pki.contoso.example/pki/Contoso%20CA.crl', kind: 'crl', from: 'issued certificates', ok: true, status: '200', thisUpdate: '2026-11-24T00:00:00Z', nextUpdate: '2026-12-01T12:00:00Z' },
    { url: 'http://pki.contoso.example/pki/Contoso%20CA.crt', kind: 'cert', from: 'issued certificates', ok: false, error: 'The remote server returned an error: (404) Not Found.' }],
  ...o });
const goodCa = (o = {}) => ({ name: 'Contoso CA', dnsHostName: 'ca01.contoso.example', local: true, published: [], editFlags: 0x11014e, interfaceFlags: 0x641, disableExtensions: [],
  security: [ace('BUILTIN\\Administrators', 'S-1-5-32-544', 'ManageCA', 'ManageCertificates'), ace('CONTOSO\\PKI Admins', sid(1300), 'ManageCA', 'ManageCertificates'), ace('Authenticated Users', 'S-1-5-11', 'Enroll')], aces: [DA],
  web: { installed: false, apps: [] }, ntlm: { restrictReceiving: 2, lmCompatibilityLevel: 5 }, ...o });
const envelope = (at, adcs, scope = 'ca01') => ({ schema: 'c360.envelope/1', collector: 'adcsaudit', host: 'HOST01', scope, collectedAt: at, certificates: [], keys: [], adcs });
const adcsData = (o = {}) => ({ forest: { name: 'contoso.example', domains: ['contoso.example'] }, collectedFrom: 'CA01',
  templates: [tpl('User'), tpl('VPN', { nameFlag: 1, aces: [DA, DU], oid: '1.3.6.1.4.1.311.21.8.1.2' }), tpl('WebServer', { nameFlag: 1, ekus: [SERVER], schemaVersion: 1 })],
  cas: [goodCa({ published: ['User', 'VPN', 'WebServer'] })], containers: [], oidGroupLinks: [],
  issued: { ca: 'Contoso CA', days: 30, truncated: false, rows: [
    row(10),
    row(11, { template: '1.3.6.1.4.1.311.21.8.1.2', requester: 'CONTOSO\\jdoe', caller: 'CONTOSO\\jdoe', sans: ['Other Name:Principal Name=administrator@contoso.example'], sidExtension: false }),
    row(12, { template: 'WebServer', ekus: [SERVER], sans: ['DNS Name=web01.contoso.example'], requester: 'CONTOSO\\webadmin', caller: 'CONTOSO\\webadmin' }),
    row(13, { requester: 'CONTOSO\\mary', caller: 'CONTOSO\\agent01', sans: ['Other Name:Principal Name=mary@contoso.example'] }),
    row(14, { template: 'Machine', requester: 'CONTOSO\\bob', caller: 'CONTOSO\\bob', sans: ['DNS Name=bob-pc.contoso.example'], ekus: [CLIENT, SERVER] }),
    row(15, { sanAttribute: 'SAN:upn=root@contoso.example', sans: ['Other Name:Principal Name=root@contoso.example'] }),
    row(16, { template: '1.3.6.1.4.1.311.21.8.1.2', notAfter: '2026-11-10T00:00:00Z', sans: ['Other Name:Principal Name=eve@contoso.example'] })
  ] },
  health: health(), pki: [ROOT, ISSUING], target: { id: 'ca01', name: 'Contoso CA', owner: 'PKI admins', connect: 'hyperv', vm: 'CA01' }, ...o });

test('issued review: template by OID, name chosen by the requester, SAN attribute, on-behalf, user on a computer template', () => {
  const inv = buildInventory([envelope('2026-11-25T10:00:00Z', adcsData())], NOW);
  const rv = inv.adcs.review;
  assert.equal(rv.rows.length, 7);
  const r = id => rv.rows.find(x => x.id === id);
  assert.deepEqual(r(10).flags, [], 'a plain User certificate built from AD is not flagged');
  assert.equal(r(11).template, 'VPN', 'v2 template matched by its OID');
  assert.deepEqual(r(11).flags.map(f => f.code), ['name-mismatch', 'risky-template', 'no-sid']);
  assert.equal(r(11).severity, 'critical', 'administrator named by jdoe');
  assert.deepEqual(r(12).flags, [], 'a WebServer certificate naming a DNS host is normal (no logon EKU)');
  assert.deepEqual(r(13).flags.map(f => f.code), ['on-behalf']);
  assert.deepEqual(r(14).flags.map(f => f.code), ['user-on-computer-template']);
  assert.deepEqual(r(15).flags.map(f => f.code).slice(0, 2), ['name-mismatch', 'san-attribute']);
  assert.equal(r(16).valid, false);
  // findings: incidents per certificate, patterns per template; the expired risky one is shown but not tracked
  const ids = rv.findings.map(f => f.id);
  assert.ok(ids.includes('issued|name-mismatch|contoso ca|request 11'));
  assert.ok(ids.includes('issued|risky-template|contoso ca|vpn'));
  assert.ok(!rv.findings.some(f => (f.requests || []).includes(16)));
  assert.equal(rv.findings[0].severity, 'critical');
  assert.match(rv.findings.find(f => f.id.includes('request 11')).fix, /Revoke Certificate, reason Key Compromise; a change: get approval first/);
  assert.equal(inv.summary.adcs.review.flagged, 4);
});

test('CA hierarchy: offline root above the issuing CA; health checks catch the broken AIA, software key and role overlap', () => {
  const inv = buildInventory([envelope('2026-11-25T10:00:00Z', adcsData())], NOW);
  const f = inv.adcs.health.forests[0];
  assert.deepEqual(f.hierarchy.map(n => [n.role, n.name, n.offline]), [['root', 'Contoso Root CA', true], ['issuing', 'Contoso CA', false]]);
  assert.equal(f.hierarchy[1].parentName, 'Contoso Root CA');
  assert.equal(f.hierarchy[1].parent, ROOT.thumbprint);
  assert.ok(f.hierarchy[1].inNtAuth);
  assert.equal(f.type, 'Enterprise subordinate');
  const st = check => inv.adcs.health.checks.filter(c => c.check === check).map(c => c.status);
  assert.deepEqual(st('url-cert'), ['fail']);
  assert.deepEqual(st('key-storage'), ['warn']);
  assert.deepEqual(st('role-separation'), ['warn']);
  assert.deepEqual(st('audit-filter'), ['pass']);
  assert.deepEqual(st('audit-policy'), ['pass']);
  assert.deepEqual(st('http-cdp'), ['pass']);
  assert.deepEqual(st('ca-type'), ['pass']);
  assert.ok(inv.adcs.health.checks.find(c => c.check === 'role-separation').detail.includes('CONTOSO\\PKI Admins'));
  assert.deepEqual(f.roles.find(r => r.right === 'ManageCA').holders, ['BUILTIN\\Administrators', 'CONTOSO\\PKI Admins']);
});

test('CA health: expired and expiring CRLs, an online enterprise root, partial auditing, LDAP-only CDP, weak hash', () => {
  const h = cleanHealth(health({ caType: 0, auditFilter: 3, osAudit: 'No Auditing', hashAlgorithm: 'SHA1',
    crlFiles: [{ name: 'a.crl', thisUpdate: '2026-11-18T00:00:00Z', nextUpdate: '2026-11-25T00:00:00Z' }, { name: 'a+.crl', thisUpdate: '2026-11-24T12:00:00Z', nextUpdate: '2026-11-26T00:00:00Z', delta: true }],
    urls: [{ url: 'ldap:///CN=Contoso%20CA,CN=CDP?certificateRevocationList?base', kind: 'crl', from: 'issued certificates', ok: true, status: 'read', thisUpdate: '2026-11-24T00:00:00Z', nextUpdate: '2026-12-01T00:00:00Z' },
      { url: 'http://pki.contoso.example/root.crl', kind: 'crl', from: 'CA certificate', ok: true, status: '200', thisUpdate: '2026-01-01T00:00:00Z', nextUpdate: '2026-12-20T00:00:00Z' }] }));
  const r = caHealth({ health: h, pki: [ROOT, ISSUING], cas: [{ name: 'Contoso CA', local: true }], forest: 'contoso.example', now: NOW });
  const byCheck = c => r.checks.filter(x => x.check === c);
  assert.equal(byCheck('crl-file').find(x => x.ca.endsWith('a.crl')).status, 'fail');
  assert.equal(byCheck('crl-file').find(x => x.ca.endsWith('a.crl')).severity, 'critical');
  assert.equal(byCheck('crl-file').find(x => x.ca.endsWith('a+.crl')).status, 'pass', '12 of 36 hours left is more than 20 percent');
  assert.equal(byCheck('ca-type')[0].status, 'warn');
  assert.match(byCheck('audit-filter')[0].detail, /not audited: certificate requests, revocations/);
  assert.equal(byCheck('audit-policy')[0].status, 'fail');
  assert.equal(byCheck('http-cdp')[0].status, 'warn');
  assert.equal(byCheck('ca-hash')[0].status, 'fail');
  const parent = byCheck('url-crl').find(x => x.ca.includes('root.crl'));
  assert.equal(parent.status, 'warn', 'offline root CRL in its last 20 percent');
  assert.match(parent.fix, /power on the root, certutil -crl/);
  assert.equal(keyStorage('SafeNet Key Storage Provider'), 'hardware');
  assert.equal(keyStorage('Microsoft Software Key Storage Provider'), 'software');
  // an expired root is critical
  const old = caHealth({ pki: [cert('Old Root', 'Old Root', '2026-01-01T00:00:00Z', ['root'])], now: NOW });
  assert.equal(old.checks[0].status, 'fail');
  assert.equal(old.checks[0].severity, 'critical');
});

test('cleaning bounds what the host sends: unknown fields dropped, bad dates and hex rejected', () => {
  const i = cleanIssued({ rows: [{ id: '5', serial: 'zz', thumbprint: 'ab', notAfter: 'never', ekus: ['1.2.3', 'x'], extra: 'dropped' }, { requester: 'no id' }] });
  assert.equal(i.rows.length, 1);
  assert.equal(i.rows[0].serial, null);
  assert.equal(i.rows[0].thumbprint, 'AB');
  assert.equal(i.rows[0].notAfter, null);
  assert.deepEqual(i.rows[0].ekus, ['1.2.3']);
  assert.equal(i.rows[0].extra, undefined);
  assert.equal(cleanIssued(null), null);
  assert.equal(reviewIssued(null), null);
});

test('tracker: new findings open with the target owner; gone from a newer audit = Fixed with that audit as closed date; back = reopened', () => {
  const inv1 = buildInventory([envelope('2026-11-25T10:00:00Z', adcsData())], NOW);
  const s1 = syncTracker(null, inv1.adcs, { now: NOW, owners: { 'contoso.example': 'PKI admins' } });
  const esc1 = Object.values(s1.items).find(i => i.source === 'hardening' && i.check === 'ESC1');
  assert.ok(esc1);
  assert.equal(esc1.owner, 'PKI admins');
  assert.equal(esc1.status, 'Open');
  assert.equal(esc1.firstSeen, '2026-11-25T10:00:00Z');
  assert.ok(esc1.fix.length > 20);
  for (const src of ['hardening', 'issued', 'health']) assert.ok(Object.values(s1.items).some(i => i.source === src), src);
  assert.equal(s1.trend.length, 1);
  assert.equal(s1.trend[0].open, Object.keys(s1.items).length);
  // the VPN template is fixed: approval required
  const fixed = adcsData({ templates: [tpl('User'), tpl('VPN', { nameFlag: 1, enrollmentFlag: 2, aces: [DA, DU], oid: '1.3.6.1.4.1.311.21.8.1.2' }), tpl('WebServer', { nameFlag: 1, ekus: [SERVER], schemaVersion: 1 })] });
  const NEXT = new Date('2026-11-26T12:00:00Z');
  const inv2 = buildInventory([envelope('2026-11-26T10:00:00Z', fixed)], NEXT);
  const s2 = syncTracker(s1, inv2.adcs, { now: NEXT });
  assert.equal(s2.items[esc1.id].status, 'Fixed');
  assert.equal(s2.items[esc1.id].closedAt, '2026-11-26T10:00:00Z');
  assert.equal(s2.items[esc1.id].closedBy, 'verified by audit');
  assert.equal(s2.trend.length, 2);
  assert.ok(s2.trend[1].open < s2.trend[0].open);
  // an older audit never closes anything
  const s2b = syncTracker(s1, buildInventory([envelope('2026-11-24T10:00:00Z', fixed)], NEXT).adcs, { now: NEXT });
  assert.equal(s2b.items[esc1.id].status, 'Open');
  // it comes back
  const s3 = syncTracker(s2, buildInventory([envelope('2026-11-27T10:00:00Z', adcsData())], NEXT).adcs, { now: new Date('2026-11-27T12:00:00Z') });
  assert.equal(s3.items[esc1.id].status, 'Open');
  assert.equal(s3.items[esc1.id].closedAt, null);
  assert.match(s3.items[esc1.id].history.at(-1).note, /found again/);
});

test('tracker store: people set owner, status and note; Fixed only by the audit; Risk accepted needs a note', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-trk-'));
  const t = createAdcsTracker(dir, { now: () => NOW });
  const inv = buildInventory([envelope('2026-11-25T10:00:00Z', adcsData())], NOW);
  t.sync(inv.adcs, {});
  const id = t.view().items[0].id;
  assert.equal(t.update(id, { owner: 'Jane (PKI)', status: 'In progress' }, 'Dana').status, 'In progress');
  assert.throws(() => t.update(id, { status: 'Fixed' }, 'Dana'), /Fixed is set only by an audit/);
  assert.throws(() => t.update(id, { status: 'Risk accepted' }, 'Dana'), /needs a note/);
  const acc = t.update(id, { status: 'Risk accepted', note: 'Accepted by CISO until 2027-03-31: lab only' }, 'Dana');
  assert.equal(acc.history.at(-1).by, 'Dana');
  assert.throws(() => t.update('nope', { owner: 'x' }), /no such finding/);
  const again = createAdcsTracker(dir, { now: () => NOW });
  assert.equal(again.view().items.find(i => i.id === id).owner, 'Jane (PKI)', 'saved to disk');
  assert.equal(again.view().summary.accepted, 1);
});

test('report and evidence pack: SOC 2 criteria, hashed files that match SHA256SUMS, valid zip', () => {
  const inv = buildInventory([envelope('2026-11-25T10:00:00Z', adcsData())], NOW);
  const state = syncTracker(null, inv.adcs, { now: NOW });
  const tracker = { items: Object.values(state.items), trend: state.trend };
  const html = auditReportHtml(inv.adcs, tracker, { now: NOW });
  for (const s of ['CC6.1', 'CC6.3', 'CC6.6', 'CC7.1', 'CC7.2', 'CC8.1', 'Findings tracker', 'CA hierarchy', 'Issued certificates review', '<svg']) assert.ok(html.includes(s), s);
  assert.doesNotMatch(html, /<script/i);
  const { files, evidenceSha256 } = evidenceFiles(inv.adcs, tracker, { now: NOW });
  assert.deepEqual(files.map(f => f.name), ['report.html', 'evidence.json', 'findings.csv', 'controls.csv', 'health.csv', 'issued.csv', 'SHA256SUMS.txt']);
  const sums = files.at(-1).body.trim().split('\n').map(l => l.split('  '));
  for (const [h, name] of sums) assert.equal(createHash('sha256').update(files.find(f => f.name === name).body).digest('hex'), h, name);
  assert.ok(files[0].body.includes(evidenceSha256), 'the report names the evidence hash');
  assert.match(files.find(f => f.name === 'findings.csv').body, /^id,source,severity,forest,check,title,object,owner,status,/);
  // zip: read it back
  const z = zip(files, NOW);
  const entries = [];
  let p = 0;
  while (z.readUInt32LE(p) === 0x04034b50) {
    const n = z.readUInt16LE(p + 26), csize = z.readUInt32LE(p + 18), crc = z.readUInt32LE(p + 14);
    const name = z.subarray(p + 30, p + 30 + n).toString();
    const data = inflateRawSync(z.subarray(p + 30 + n, p + 30 + n + csize));
    assert.equal(crc32(data), crc);
    entries.push([name, data.toString()]);
    p += 30 + n + csize;
  }
  assert.deepEqual(entries.map(e => e[0]), files.map(f => f.name));
  assert.equal(entries[1][1], files[1].body);
  assert.equal(z.readUInt32LE(z.length - 22), 0x06054b50);
});

test('targets: validated, no passwords, ids from the VM name, run requests, host state shown', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-tgt-'));
  let clock = new Date('2026-11-25T10:00:00Z');
  const t = createAdcsTargets(dir, { now: () => clock });
  assert.deepEqual(t.list(), { targets: [], listExists: false });
  const a = t.add({ vm: 'CA02', secret: 'fabrikam-admin', name: 'Fabrikam Issuing CA', owner: 'PKI team' }, 'Dana');
  assert.equal(a.id, 'ca02');
  assert.equal(a.connect, 'hyperv');
  assert.equal(a.addedBy, 'Dana');
  assert.equal(a.password, undefined);
  assert.throws(() => t.add({ vm: 'CA02', secret: 'x' }), /already exists/);
  assert.throws(() => cleanTarget({ vm: 'bad;vm', secret: 's' }), /VM name/);
  assert.throws(() => cleanTarget({ vm: 'CA02', secret: 'has space' }), /vault secret/);
  assert.throws(() => cleanTarget({ vm: 'CA02', secret: 's', user: 'no-domain' }), /DOMAIN\\name/);
  assert.equal(cleanTarget({ connect: 'local', name: 'CA03' }).id, 'local-ca03');
  const n = cleanTarget({ server: 'CA04.Fabrikam.Example', secret: 'ca-read', name: 'Fabrikam CA 04' });
  assert.deepEqual([n.connect, n.id, n.server, n.vm, n.secret], ['network', 'ca04.fabrikam.example', 'ca04.fabrikam.example', '', 'ca-read']);
  assert.throws(() => cleanTarget({ server: 'ca04', secret: 's' }), /full DNS name/);
  assert.throws(() => cleanTarget({ server: 'ca04.fabrikam.example' }), /vault secret/);
  assert.throws(() => cleanTarget({ server: 'ca04.fabrikam.example', secret: 's', domain: 'bad domain' }), /domain/);
  let l = t.list();
  assert.equal(l.targets[0].runPending, true, 'a new target is queued for its first run');
  // the host task ran it
  writeFileSync(path.join(dir, 'adcs-targets.state.json'), JSON.stringify({ ca02: { lastRunAt: '2026-11-25T10:05:00Z', ok: true, forest: 'fabrikam.example', message: 'ok', ranOn: 'HOST01' } }));
  l = t.list();
  assert.equal(l.targets[0].runPending, false);
  assert.equal(l.targets[0].last.forest, 'fabrikam.example');
  clock = new Date('2026-11-25T11:00:00Z');
  t.requestRun('ca02');
  assert.equal(t.list().targets[0].runPending, true);
  assert.equal(t.update('ca02', { enabled: false, owner: 'SEC PKI' }).enabled, false);
  assert.throws(() => t.requestRun('nope'), /no such target/);
  assert.deepEqual(t.remove('ca02'), { removed: 'ca02' });
  assert.deepEqual(t.list().targets, []);
});

test('server: targets, tracker, report and evidence pack routes; changes need the dashboard header', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-srv-'));
  const inbox = path.join(dir, 'inbox'); mkdirSync(inbox);
  writeFileSync(path.join(inbox, 'adcsaudit-HOST01-ca01.json'), JSON.stringify(envelope('2026-11-25T10:00:00Z', adcsData())));
  const app = createApp({ inboxDir: inbox, proofsDir: dir, now: () => NOW, auth: { router: (req, res, next) => { req.c360User = { name: 'Dana' }; next(); }, config: {}, showDetails: () => true } });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise(r => srv.once('listening', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const H = { 'content-type': 'application/json', Host: `localhost:${srv.address().port}` };
  try {
    const inv = await (await fetch(`${base}/api/inventory`, { headers: H })).json();
    assert.equal(inv.adcs.review.rows.length, 7);
    const tr = await (await fetch(`${base}/api/adcs/tracker`, { headers: H })).json();
    assert.ok(tr.items.length > 5);
    assert.equal(tr.items[0].owner, 'PKI admins', 'owner from the target');
    const id = encodeURIComponent(tr.items[0].id);
    assert.equal((await fetch(`${base}/api/adcs/tracker/${id}`, { method: 'POST', headers: H, body: JSON.stringify({ status: 'In progress' }) })).status, 403);
    const up = await fetch(`${base}/api/adcs/tracker/${id}`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' }, body: JSON.stringify({ status: 'In progress' }) });
    assert.equal(up.status, 200);
    assert.equal((await up.json()).history.at(-1).by, 'Dana');
    const rep = await fetch(`${base}/api/adcs/report.html`, { headers: H });
    assert.equal(rep.status, 200);
    assert.match(rep.headers.get('content-security-policy'), /style-src 'unsafe-inline'/);
    assert.doesNotMatch(rep.headers.get('content-security-policy'), /script-src/);
    assert.match(await rep.text(), /SOC 2 Trust Services Criteria/);
    const pack = await fetch(`${base}/api/adcs/evidence-pack.zip`, { headers: H });
    assert.equal(pack.headers.get('content-type'), 'application/zip');
    assert.equal(Buffer.from(await pack.arrayBuffer()).readUInt32LE(0), 0x04034b50);
    const add = await fetch(`${base}/api/adcs/targets`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' }, body: JSON.stringify({ vm: 'CA02', secret: 'ca02-admin', owner: 'PKI team' }) });
    assert.equal(add.status, 201);
    const bad = await fetch(`${base}/api/adcs/targets`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' }, body: JSON.stringify({ vm: 'CA02;rm', secret: 'x' }) });
    assert.equal(bad.status, 400);
    const list = await (await fetch(`${base}/api/adcs/targets`, { headers: H })).json();
    assert.deepEqual(list.targets.map(x => x.id), ['ca02']);
    assert.ok(JSON.parse(readFileSync(path.join(dir, 'adcs-targets.json'), 'utf8')).targets[0].secret === 'ca02-admin');
    assert.equal((await fetch(`${base}/api/adcs/targets/ca02/run`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' } })).status, 200);
    assert.equal((await fetch(`${base}/api/adcs/targets/ca02/remove`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' } })).status, 200);
  } finally { srv.close(); }
});

test('the collector reads the CA database, CA health and the PKI certificates, and takes its targets from the shared list', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  for (const s of ["'Request.RequesterName'", "'Request.CallerName'", "'Request.RequestAttributes'", 'RawCertificate', 'SetRestriction', 'CACertHash', 'AuditFilter', 'auditpol.exe',
    '0CCE9221-69AE-11D9-BED3-505054503030', 'CertEnroll', 'Get-CrlFacts', 'Test-PkiUrl', 'NTAuthCertificates', 'adcs-targets.json', 'adcs-targets.state.json', 'adcs-run-requests.json', '-Scheduled', 'RepetitionInterval'])
    assert.ok(ps.includes(s), s);
  assert.match(ps, /Only '\$AdminSecret' \(C360_CA_ADMIN_SECRET\) may be a bare password/);
  assert.match(ps, /-ArgumentList \$opt/);
});

// AD CS URLs carry the CA name with its spaces, and Windows shows them as "URL=<plain> (<encoded>)". Cutting at the first
// space checked ".../pki/SEC" and reported every CDP and AIA of such a CA as 404.
test('collector: CDP and AIA addresses with spaces are read whole, encoded form preferred', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  const m = ps.match(/\$line -match '(URL=[^']+)'\) \{ \$list \+= @\{ url = \$\(if \(\$Matches\[2\]\) \{ \$Matches\[2\] \} else \{ \$Matches\[1\] \}\)/);
  assert.ok(m, 'URL line parser');
  const re = new RegExp(m[1]);
  const pick = line => { const x = line.match(re); return x && (x[2] || x[1]); };
  assert.equal(pick('URL=http://ca.example.test/pki/Example Root CA.crl (http://ca.example.test/pki/Example%20Root%20CA.crl)'), 'http://ca.example.test/pki/Example%20Root%20CA.crl');
  assert.equal(pick('     URL=http://ca.example.test/pki/root.crl'), 'http://ca.example.test/pki/root.crl');
  assert.equal(pick('URL=ldap:///CN=Example%20CA,CN=CDP?certificateRevocationList?base?objectClass=cRLDistributionPoint\r'), 'ldap:///CN=Example%20CA,CN=CDP?certificateRevocationList?base?objectClass=cRLDistributionPoint');
});

// Windows PowerShell 5.1 (inside the CA VM) reads "X::M((a) -replace 'p', '')" as two method arguments, so a -replace
// passed straight to a .NET method must sit in its own brackets. A miss empties every issued-certificate row.
test('collector: -replace passed to a .NET method is bracketed', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  assert.doesNotMatch(ps, /::\w+\(\([^()]*(\([^()]*\))?[^()]*\) -replace '[^']*', '[^']*'\)/);
  assert.match(ps, /FromBase64String\(\(\(\[string\]\$v\['RawCertificate'\]\) -replace '\\s', ''\)\)/);
});
