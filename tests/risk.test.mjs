// Risk trend: one register across AD CS findings, certificate posture, certificate expiry and Detections alerts, a daily
// point per area and severity, time to closure against fix-by targets, and the hashed SOC 2 report and evidence pack.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { certificateRisks, adcsRisks, detectionRisks, syncRisk, mergeTrend, riskView, riskEvidenceFiles, createRiskStore, FIX_BY_DAYS, pointScore } from '../server/risk.mjs';
import { createApp } from '../server/index.mjs';

const DAY = 86400000;
const NOW = new Date('2026-11-28T12:00:00Z');
const ago = d => new Date(NOW.getTime() - d * DAY).toISOString();
const cert = (id, findings, o = {}) => ({ id, commonName: `${id}.contoso.example`, daysRemaining: 20, posture: { grade: 'bad', findings }, ...o });

test('certificate risks: warn and bad findings only, worst per certificate and check; expired and installed is critical', () => {
  const inv = { certificates: [
    cert('web', [{ sev: 'bad', check: 'Expiry', detail: 'Expired 3 days ago and still installed' }, { sev: 'warn', check: 'Key protection', detail: 'Private key in software' }, { sev: 'bad', check: 'Key protection', detail: 'Private key is exportable' }, { sev: 'info', check: 'Lifetime', detail: 'long' }], { daysRemaining: -3 }),
    cert('vpn', [{ sev: 'warn', check: 'Expiry', detail: 'Expires in 20 days' }]),
    { id: 'skip', posture: null }
  ] };
  const r = certificateRisks(inv);
  assert.equal(r.length, 3);
  const exp = r.find(x => x.id === 'cert|web|Expiry');
  assert.equal(exp.severity, 'critical'); assert.equal(exp.area, 'Certificate expiry');
  assert.equal(r.find(x => x.id === 'cert|web|Key protection').severity, 'high');
  assert.equal(r.find(x => x.id === 'cert|vpn|Expiry').severity, 'medium');
});

test('AD CS and Detections items map to one status set; suppressed open alerts are risk accepted; close time from history', () => {
  const a = adcsRisks({ items: [{ id: 'x', severity: 'high', title: 'ESC8', status: 'Fixed', firstSeen: ago(10), closedAt: ago(2), closedBy: 'verified by audit', forest: 'contoso.example' }] });
  assert.equal(a[0].id, 'adcs|x'); assert.equal(a[0].closedAt, ago(2));
  const d = detectionRisks([
    { id: 'n', ruleId: 'D1', rule: 'Private key exported', severity: 'high', status: 'New', at: ago(1), firstSeen: ago(1), entity: { name: 'HOST01' }, history: [] },
    { id: 's', ruleId: 'D2', severity: 'medium', status: 'New', firstSeen: ago(5), entity: { name: 'HOST02' }, history: [], suppressed: 'sup1' },
    { id: 'r', ruleId: 'D3', severity: 'critical', status: 'Resolved', firstSeen: ago(6), entity: { name: 'HOST03' }, history: [{ at: ago(5), status: 'Investigating' }, { at: ago(4), by: 'Dana', status: 'Resolved' }] },
    { id: 'f', ruleId: 'D4', severity: 'low', status: 'False positive', firstSeen: ago(3), entity: { name: 'HOST04' }, history: [{ at: ago(2), status: 'False positive' }] }
  ]);
  assert.deepEqual(d.map(x => x.status), ['Open', 'Risk accepted', 'Fixed', 'False positive']);
  assert.equal(d[2].closedAt, ago(4)); assert.equal(d[2].closedBy, 'Dana');
});

test('sync: certificate items open, close when gone (verified), reopen when back; an empty inventory closes nothing', () => {
  const r1 = [{ id: 'cert|a|Expiry', area: 'Certificate expiry', severity: 'high', title: 'Expires in 5 days', object: 'a' }];
  const adcs = [{ id: 'adcs|1', area: 'AD CS', severity: 'critical', status: 'Open' }, { id: 'adcs|2', area: 'AD CS', severity: 'low', status: 'Risk accepted' }];
  let s = syncRisk(null, { certRisks: r1, others: adcs }, { now: new Date(ago(3)) });
  assert.equal(s.items['cert|a|Expiry'].status, 'Open');
  assert.equal(s.trend[0].open, 2);
  assert.equal(s.trend[0].score, 15, 'critical 10 + high 5; risk accepted does not count');
  s = syncRisk(s, { certRisks: [], others: adcs, inventorySeen: false }, { now: new Date(ago(2)) });
  assert.equal(s.items['cert|a|Expiry'].status, 'Open', 'nothing collected yet is not a fix');
  s = syncRisk(s, { certRisks: [], others: adcs }, { now: new Date(ago(1)) });
  assert.equal(s.items['cert|a|Expiry'].status, 'Fixed');
  assert.equal(s.items['cert|a|Expiry'].closedAt, ago(1));
  assert.equal(s.trend.length, 3);
  s = syncRisk(s, { certRisks: r1, others: adcs }, { now: NOW });
  assert.equal(s.items['cert|a|Expiry'].status, 'Open');
  assert.equal(s.items['cert|a|Expiry'].firstSeen, ago(3), 'first seen is kept across a reopen');
  const again = syncRisk(s, { certRisks: r1, others: [] }, { now: new Date(NOW.getTime() + 3600_000) });
  assert.equal(again.trend.length, 4, 'one point per day: the same day is replaced');
  assert.equal(again.trend[3].open, 1);
});

test('trend: days before the risk trend started come from the AD CS tracker', () => {
  const merged = mergeTrend([{ date: '2026-11-27', areas: { 'AD CS': { critical: 0, high: 1, medium: 0, low: 0 } }, open: 1, score: 5 }],
    [{ date: '2026-11-25', critical: 1, high: 2, medium: 0, low: 0 }, { date: '2026-11-27', critical: 9, high: 9, medium: 9, low: 9 }]);
  assert.deepEqual(merged.map(p => p.date), ['2026-11-25', '2026-11-27']);
  assert.equal(merged[0].adcsOnly, true); assert.equal(merged[0].score, 20);
  assert.equal(merged[1].open, 1, 'the risk trend wins on days it has');
  assert.equal(pointScore({ x: { critical: 1, high: 1, medium: 1, low: 1 } }), 18);
});

test('view: overdue against fix-by, on-time closes, medians, ageing, weekly flow and the score 30 days ago', () => {
  const state = { startedAt: ago(40), items: {
    'cert|old|Expiry': { id: 'cert|old|Expiry', area: 'Certificate expiry', severity: 'high', title: 'Expired', object: 'old', status: 'Open', firstSeen: ago(45), closedAt: null, history: [] },
    'cert|new|Key size': { id: 'cert|new|Key size', area: 'Certificate posture', severity: 'high', title: 'RSA 1024', object: 'new', status: 'Open', firstSeen: ago(2), closedAt: null, history: [] },
    'cert|done|Expiry': { id: 'cert|done|Expiry', area: 'Certificate expiry', severity: 'medium', title: 'Expires', object: 'done', status: 'Fixed', firstSeen: ago(20), closedAt: ago(10), closedBy: 'verified: no longer in the inventory', history: [] }
  }, trend: [{ date: ago(35).slice(0, 10), areas: {}, open: 9, score: 40 }, { date: NOW.toISOString().slice(0, 10), areas: {}, open: 3, score: 12 }] };
  const adcs = [{ id: 'adcs|late', area: 'AD CS', severity: 'critical', title: 'ESC1', status: 'Fixed', firstSeen: ago(30), closedAt: ago(10) }];
  const v = riskView(state, { adcs, detections: [], now: NOW });
  assert.equal(v.summary.open, 2);
  assert.equal(v.summary.overdue, 1, 'high open 45 days is past its 30-day fix-by');
  assert.equal(v.items[0].id, 'cert|old|Expiry', 'overdue first');
  assert.equal(v.summary.score, 10);
  assert.equal(v.summary.scoreThen, 40);
  assert.equal(v.summary.fixed30, 2);
  assert.equal(v.summary.onTime90, 50, 'medium closed in 10 of 90 days on time; critical closed in 20 of 7 days late');
  const crit = v.bySeverity.find(s => s.severity === 'critical');
  assert.equal(crit.fixBy, FIX_BY_DAYS.critical); assert.equal(crit.onTime90, 0); assert.equal(crit.medianDaysToFix, 20);
  assert.equal(v.byArea.find(a => a.area === 'Certificate expiry').overdue, 1);
  assert.equal(v.aging.find(b => b.label === 'Over 90 days').high, 0);
  assert.equal(v.aging.find(b => b.label === '31-90 days').high, 1);
  assert.equal(v.flow.length, 12);
  assert.equal(v.flow.reduce((n, w) => n + w.closed, 0), 2);
});

test('evidence pack: report, register, trend and SHA256SUMS with matching hashes; CSV cells cannot start a formula', () => {
  const v = riskView({ items: { 'cert|x|Shadow': { id: 'cert|x|Shadow', area: 'Certificate posture', severity: 'medium', title: '=HYPERLINK("x")', object: 'x', status: 'Open', firstSeen: ago(1), history: [] } }, trend: [{ date: '2026-11-28', areas: { 'Certificate posture': { critical: 0, high: 0, medium: 1, low: 0 } }, open: 1, score: 2 }] }, { now: NOW });
  const files = riskEvidenceFiles(v);
  assert.deepEqual(files.map(f => f.name), ['report.html', 'evidence.json', 'register.csv', 'trend.csv', 'SHA256SUMS.txt']);
  for (const f of files) assert.equal(f.sha256, createHash('sha256').update(f.body).digest('hex'));
  const sums = files.at(-1).body;
  for (const f of files.slice(0, -1)) assert.ok(sums.includes(`${f.sha256}  ${f.name}`), f.name);
  assert.match(files[2].body, /"'=HYPERLINK\(""x""\)"/);
  const html = files[0].body;
  assert.match(html, /CC4\.2/); assert.match(html, /<svg/); assert.doesNotMatch(html, /<script/);
  for (const f of files.slice(1, 4)) assert.ok(html.includes(f.sha256), `report lists the hash of ${f.name}`);
});

test('store: saved in risk-trend.json and survives a restart', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-risk-'));
  const s = createRiskStore(dir, { now: () => NOW });
  s.sync({ certRisks: [{ id: 'cert|a|Shared', area: 'Certificate posture', severity: 'medium', title: 'Shared', object: 'a' }], others: [], inventorySeen: true });
  const again = createRiskStore(dir, { now: () => NOW });
  assert.equal(again.state().items['cert|a|Shared'].status, 'Open');
  assert.ok(JSON.parse(readFileSync(path.join(dir, 'risk-trend.json'), 'utf8')).trend.length === 1);
});

test('server: risk trend, report (own CSP, no script) and evidence pack routes, from a real inventory', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-risksrv-'));
  const inbox = path.join(dir, 'inbox'); mkdirSync(inbox);
  const der = new X509Certificate(readFileSync(new URL('./fixtures/leaf1.pem', import.meta.url), 'utf8')).raw.toString('base64');
  const when = new Date('2027-07-01T00:00:00Z');   // leaf1 expired 2027-05-28: expired and installed
  writeFileSync(path.join(inbox, 'windows-TESTPC.json'), JSON.stringify({ schema: 'c360.envelope/1', collector: 'windows', host: 'TESTPC', collectedAt: when.toISOString(), certificates: [{ der, location: 'LocalMachine\\My' }], keys: [] }));
  const app = createApp({ inboxDir: inbox, proofsDir: dir, now: () => when, auth: { router: (req, res, next) => { req.c360User = { name: 'Dana' }; next(); }, config: {}, showDetails: () => true } });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise(r => srv.once('listening', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const H = { Host: `localhost:${srv.address().port}` };
  try {
    const v = await (await fetch(`${base}/api/risk/trend`, { headers: H })).json();
    const exp = v.items.find(i => i.area === 'Certificate expiry');
    assert.ok(exp, 'the expired installed certificate is in the register');
    assert.equal(exp.severity, 'critical');
    assert.equal(v.trend.length, 1);
    assert.ok(v.summary.score >= 10);
    const rep = await fetch(`${base}/api/risk/report.html`, { headers: H });
    assert.equal(rep.status, 200);
    assert.match(rep.headers.get('content-security-policy'), /default-src 'none'/);
    assert.match(await rep.text(), /Risk trend report/);
    const pack = Buffer.from(await (await fetch(`${base}/api/risk/evidence-pack.zip`, { headers: H })).arrayBuffer());
    assert.equal(pack.readUInt32LE(0), 0x04034b50);
    const nameLen = pack.readUInt16LE(26), packed = pack.readUInt32LE(18);
    assert.equal(pack.subarray(30, 30 + nameLen).toString(), 'report.html');
    assert.match(inflateRawSync(pack.subarray(30 + nameLen, 30 + nameLen + packed)).toString(), /SOC 2/);
    assert.ok(JSON.parse(readFileSync(path.join(dir, 'risk-trend.json'), 'utf8')).items);
  } finally { srv.close(); }
});

test('dashboard: Risk trend page in the rail with its guide, report and evidence pack links', () => {
  const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
  const html = read('public/index.html'), app = read('public/app.js');
  assert.match(html, /<a class="nav-item" href="#risk" data-tab="risk"><span data-nav-icon="activity"><\/span>Risk trend<\/a>/);
  assert.match(app, /risk: renderRisk/);
  assert.match(app, /href: '\/api\/risk\/report\.html'/);
  assert.match(app, /href: '\/api\/risk\/evidence-pack\.zip'/);
  assert.match(read('tools/build-static-demo.mjs'), /'\/api\/risk\/trend'/);
});
