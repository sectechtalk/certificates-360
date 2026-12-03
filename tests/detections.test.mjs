process.env.C360_AUTH ??= 'none';   // these tests cover the Detections API, not sign-in
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { RULES, TECHNIQUES, collectDetections, hitFromRow, hitFromAudit, inventoryHits, cleanDetections, createDetectionStore, detectionsView } from '../server/detections.mjs';
import { createApp } from '../server/index.mjs';

const NOW = new Date('2026-11-26T12:00:00Z');
const jwt = roles => `x.${Buffer.from(JSON.stringify({ roles })).toString('base64url')}.y`;
const SECRET = 'not-a-real-secret-value-123';
const ENV = { F360_TENANT_ID: '11111111-2222-3333-4444-555555555555', F360_CLIENT_ID: '0f1e2d3c-aaaa-bbbb-cccc-1234567890ab', F360_CLIENT_SECRET: SECRET, C360_HOST: 'HOST01' };
const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });

test('every rule has an id, source, severity, ATT&CK techniques that exist, triage text, and bounded KQL', () => {
  const ids = RULES.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const r of RULES) {
    assert.match(r.id, /^[DEIAG]\d$/);
    assert.ok(['defender', 'entra', 'aws', 'gcp', 'inventory'].includes(r.source));
    assert.ok(['critical', 'high', 'medium', 'low'].includes(r.severity));
    assert.ok(r.mitre.length >= 1);
    for (const m of r.mitre) { assert.match(m, /^T\d{4}(\.\d{3})?$/); assert.ok(TECHNIQUES[m], `${r.id}: ${m} missing from TECHNIQUES`); }
    assert.ok(r.what.length > 60 && r.falsePositives.length > 10 && r.response.length >= 1, `${r.id}: triage text`);
    if (r.source === 'defender') {
      assert.match(r.kql, /Timestamp > ago\(1d\)/, `${r.id}: one-day look-back`);
      assert.match(r.kql, /\| take 200$/, `${r.id}: row cap`);
      assert.match(r.kql, /\| project Timestamp, DeviceName, AccountName, FileName, FolderPath, CommandLine, RegistryKey, SHA256, ReportId/);
    }
    if (r.source === 'entra') assert.ok(r.audit instanceof RegExp);
    if (r.source === 'aws') assert.ok(r.events.length >= 1 && r.events.every(n => /^[A-Z][A-Za-z]+$/.test(n)), `${r.id}: CloudTrail event names`);
    if (r.source === 'gcp') assert.ok(r.methods.length >= 1, `${r.id}: audit log methods`);
  }
});

test('collector: without the Graph permissions it calls no hunting or audit API and says which permission to grant', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => { calls.push(url); if (url.includes('/oauth2/')) return json({ access_token: jwt([]) }); throw new Error('unexpected call'); };
  const e = await collectDetections({ env: ENV, fetchImpl, now: () => NOW });
  assert.equal(calls.length, 1, 'only the token request');
  assert.equal(e.collector, 'detections');
  const states = Object.fromEntries(e.detections.runs.map(r => [r.ruleId, r]));
  assert.equal(states.D1.state, 'permission');
  assert.match(states.D1.message, /ThreatHunting\.Read\.All.*Grant-C360DetectionsAccess\.ps1 -Apply/);
  assert.match(states.E1.message, /AuditLog\.Read\.All/);
  assert.equal(states.I1, undefined, 'inventory rules are not part of the collector');
});

test('collector: with the permissions it runs every Defender rule and the audit log, and maps rows to hits', async () => {
  const bodies = [];
  const fetchImpl = async (url, init) => {
    if (url.includes('/oauth2/')) { assert.match(String(init.body), /scope=https%3A%2F%2Fgraph\.microsoft\.com%2F\.default/); return json({ access_token: jwt(['ThreatHunting.Read.All', 'AuditLog.Read.All']) }); }
    if (url.endsWith('/security/runHuntingQuery')) {
      const q = JSON.parse(init.body).Query; bodies.push(q);
      if (q.includes('exportpfx')) return json({ results: [{ Timestamp: '2026-11-26T10:00:00Z', DeviceName: 'web01.contoso.example', AccountName: 'it-admin01', FileName: 'certutil.exe', CommandLine: 'certutil -exportPFX My 01 out.pfx', ReportId: 7, SHA256: 'A'.repeat(64) }] });
      if (q.includes('crypto::capi')) { const err = json({ error: { message: 'Syntax error' } }, 400); return err; }
      return json({ results: [] });
    }
    if (url.includes('/auditLogs/directoryAudits')) {
      assert.match(decodeURIComponent(url), /activityDateTime ge 2026-11-25T12:00:00\.000Z/);
      return json({ value: [
        { id: 'a1', activityDisplayName: 'Update application – Certificates and secrets management ', activityDateTime: '2026-11-26T09:00:00Z', result: 'success',
          initiatedBy: { user: { userPrincipalName: 'admin@contoso.example' } }, targetResources: [{ displayName: 'Contoso Payroll', type: 'Application' }] },
        { id: 'a2', activityDisplayName: 'Add service principal credentials', activityDateTime: '2026-11-26T09:30:00Z', result: 'success',
          initiatedBy: { app: { displayName: 'Some automation' } }, targetResources: [{ displayName: 'Contoso API', type: 'ServicePrincipal' }] },
        { id: 'a3', activityDisplayName: 'Add user', activityDateTime: '2026-11-26T09:40:00Z', result: 'success', targetResources: [] },
        { id: 'a4', activityDisplayName: 'Set federation settings on domain', activityDateTime: '2026-11-26T09:50:00Z', result: 'failure', targetResources: [{ displayName: 'contoso.example' }] }] });
    }
    throw new Error(`unexpected ${url}`);
  };
  const e = await collectDetections({ env: ENV, fetchImpl, now: () => NOW });
  assert.equal(bodies.length, RULES.filter(r => r.source === 'defender').length);
  const runs = Object.fromEntries(e.detections.runs.map(r => [r.ruleId, r]));
  assert.equal(runs.D1.state, 'ok'); assert.equal(runs.D1.hits, 1);
  assert.equal(runs.D2.state, 'error'); assert.match(runs.D2.message, /Defender refused the query/);
  assert.equal(runs.E1.hits, 2); assert.equal(runs.E2.hits, 0, 'a failed change is not a hit');
  const d1 = e.detections.hits.find(h => h.ruleId === 'D1');
  assert.equal(d1.entity.name, 'web01.contoso.example');
  assert.equal(d1.evidence['SHA-256'], 'a'.repeat(64));
  const sp = e.detections.hits.find(h => h.entity.name === 'Contoso API');
  assert.equal(sp.severity, 'high', 'a credential on a service principal is rated high');
  assert.ok(!JSON.stringify(e).includes(SECRET), 'the client secret is never in the envelope');
});

test('collector: a 403 from Defender reads as a missing permission; sign-in errors never echo the secret', async () => {
  const e = await collectDetections({ env: ENV, now: () => NOW, fetchImpl: async url => (url.includes('/oauth2/') ? json({ access_token: jwt(['ThreatHunting.Read.All', 'AuditLog.Read.All']) })
    : json({ error: { message: 'Forbidden' } }, 403)) });
  const ms = id => ['defender', 'entra'].includes(RULES.find(r => r.id === id).source);
  assert.ok(e.detections.runs.filter(r => ms(r.ruleId)).every(r => r.state === 'permission'));
  assert.ok(e.detections.runs.filter(r => !ms(r.ruleId)).every(r => r.state === 'off'), 'AWS and Google rules are off until those clouds are connected');
  const bad = await collectDetections({ env: ENV, now: () => NOW, fetchImpl: async () => json({ error: 'invalid_client', error_description: `bad secret ${SECRET}` }, 401) });
  assert.equal(bad.errors.length, 1);
  assert.ok(!bad.errors[0].includes(SECRET));
  const sample = await collectDetections({ env: {}, now: () => NOW, fetchImpl: async () => { throw new Error('no calls'); } });
  assert.ok(sample.detections.runs.every(r => r.state === 'off'));
});

test('hit ids are stable, so hourly re-runs over the same day keep one alert per event', () => {
  const rule = RULES.find(r => r.id === 'D3');
  const row = { Timestamp: '2026-11-26T08:00:00Z', DeviceName: 'WEB01', RegistryKey: 'HKLM\\...\\Root\\Certificates\\AB', ReportId: 3 };
  assert.equal(hitFromRow(rule, row).id, hitFromRow(rule, { ...row }).id);
  assert.notEqual(hitFromRow(rule, row).id, hitFromRow(rule, { ...row, DeviceName: 'WEB02' }).id);
  assert.equal(hitFromRow(rule, { DeviceName: 'x' }), null, 'no time, no hit');
  assert.equal(hitFromAudit({ activityDisplayName: 'Delete user', activityDateTime: '2026-11-26T08:00:00Z' }), null);
});

test('inventory rules: shadow public certificates, and new Entra credentials only while E1 is not running', () => {
  const inv = { generatedAt: NOW.toISOString(),
    certificates: [{ id: 'c1', commonName: 'login.contoso.example', shadow: ['issued by a CA you do not use'], daysRemaining: 40, notBefore: '2026-11-20T00:00:00Z', issuer: 'CN=Other CA' },
      { id: 'c2', commonName: 'old.contoso.example', shadow: ['x'], daysRemaining: -1 }, { id: 'c3', commonName: 'ok.contoso.example', shadow: [], daysRemaining: 40 }],
    entraCredentials: [{ id: 'f360:1', type: 'app-client-secret', name: 'new', createdAt: '2026-11-24T00:00:00Z', app: { name: 'Contoso Payroll' } },
      { id: 'f360:2', type: 'app-client-secret', name: 'old', createdAt: '2026-10-01T00:00:00Z', app: { name: 'Contoso HR' } },
      { id: 'f360:3', type: 'app-client-secret', name: 'sample', createdAt: '2026-11-25T00:00:00Z', app: { name: 'Sample' }, sample: true }] };
  const hits = inventoryHits(inv, NOW);
  assert.deepEqual(hits.map(h => h.ruleId).sort(), ['I1', 'I2']);
  assert.equal(hits.find(h => h.ruleId === 'I2').entity.name, 'Contoso Payroll');
  assert.deepEqual(inventoryHits(inv, NOW, { e1Running: true }).map(h => h.ruleId), ['I1']);
});

test('store: new hits become New alerts; status needs a note to close; suppressions need a reason and hide alerts', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'c360-det-'));
  let t = NOW;
  const store = createDetectionStore(dir, { now: () => t });
  const hit = { id: 'a'.repeat(24), ruleId: 'D1', at: '2026-11-26T10:00:00Z', entity: { kind: 'device', name: 'WEB01' }, actor: 'x', summary: 's', evidence: {} };
  store.sync([hit]); store.sync([hit]);
  assert.equal(Object.keys(store.state().alerts).length, 1);
  assert.equal(store.update(hit.id, { status: 'Investigating' }, 'Analyst').status, 'Investigating');
  assert.throws(() => store.update(hit.id, { status: 'Resolved' }, 'Analyst'), /needs a note/);
  assert.throws(() => store.update(hit.id, { status: 'Gone' }, 'Analyst'), /status must be one of/);
  assert.equal(store.update(hit.id, { status: 'Resolved', note: 'planned export, CHG0042' }, 'Analyst').history.length, 2);
  assert.throws(() => store.suppress({ alertId: hit.id, reason: 'ok' }, 'Analyst'), /needs a reason/);
  assert.throws(() => store.suppress({ alertId: hit.id, reason: 'backup software on this server', days: 0 }, 'Analyst'), /days/);
  const s = store.suppress({ alertId: hit.id, reason: 'backup software on this server', days: 30 }, 'Analyst');
  const later = { ...hit, id: 'b'.repeat(24), at: '2026-11-26T11:00:00Z' };
  store.sync([later]);
  let view = detectionsView({ collected: null, store, now: t });
  assert.equal(view.alerts.find(a => a.id === later.id).suppressed, s.id, 'same rule, same device: suppressed');
  assert.equal(view.summary.open, 0);
  t = new Date(NOW.getTime() + 31 * 86400000);
  view = detectionsView({ collected: null, store, now: t });
  assert.equal(view.alerts.find(a => a.id === later.id).suppressed, null, 'a suppression ends on its own');
  // state survives a restart
  assert.equal(Object.keys(createDetectionStore(dir).state().alerts).length, 2);
});

test('view: rule states, ATT&CK coverage and the grant hint come from the latest run', () => {
  const store = { state: () => ({ alerts: {}, suppressions: [] }) };
  const collected = cleanDetections([{ collector: 'detections', host: 'HOST01', collectedAt: NOW.toISOString(), detections: {
    runs: [{ ruleId: 'D1', state: 'ok', rows: 0, hits: 0 }, { ruleId: 'E1', state: 'permission', message: 'grant' }, { ruleId: 'ZZ', state: 'ok' }], hits: [{ id: 'nope', ruleId: 'D1', at: 'x' }] } }]);
  assert.equal(collected.runs.length, 2, 'unknown rules dropped');
  assert.equal(collected.hits.length, 0, 'malformed hits dropped');
  const v = detectionsView({ collected, store, now: NOW });
  assert.equal(v.rules.find(r => r.id === 'D1').run.state, 'ok');
  assert.equal(v.rules.find(r => r.id === 'E1').run.state, 'permission');
  assert.equal(v.rules.find(r => r.id === 'D2').run.state, 'off');
  assert.equal(v.rules.find(r => r.id === 'I1').run.state, 'ok', 'inventory rules always run');
  assert.ok(v.coverage.find(c => c.id === 'T1552.004').running);
  assert.ok(!v.coverage.find(c => c.id === 'T1484.002').running);
  assert.equal(v.grantScript, 'tools/Grant-C360DetectionsAccess.ps1');
});

test('API: GET /api/detections; triage and suppress need X-C360-Request and keep c360 state only', async () => {
  const inbox = await mkdtemp(path.join(os.tmpdir(), 'c360-in-')), tests = await mkdtemp(path.join(os.tmpdir(), 'c360-t-'));
  const id = 'c'.repeat(24);
  await writeFile(path.join(inbox, 'detections-HOST01.json'), JSON.stringify({ schema: 'c360.envelope/1', collector: 'detections', host: 'HOST01', collectedAt: new Date().toISOString(),
    certificates: [], keys: [], errors: [], detections: { runs: [{ ruleId: 'D2', state: 'ok', rows: 1, hits: 1 }],
      hits: [{ id, ruleId: 'D2', at: new Date().toISOString(), entity: { kind: 'device', name: 'HOST02' }, actor: 'x', summary: 'certipy req', evidence: { 'Command line': 'certipy req' } }] } }));
  const server = createApp({ inboxDir: inbox, proofsDir: tests }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body, headers = { 'X-C360-Request': '1' }) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  try {
    const v = await (await fetch(`${base}/api/detections`)).json();
    assert.equal(v.alerts.length, 1);
    assert.equal(v.alerts[0].severity, 'critical');
    assert.equal(v.summary.highOrCritical, 1);
    assert.equal((await post(`/api/detections/alerts/${id}`, { status: 'Investigating' }, {})).status, 403);
    assert.equal((await (await post(`/api/detections/alerts/${id}`, { status: 'Investigating', note: 'INC1' })).json()).status, 'Investigating');
    assert.equal((await post(`/api/detections/alerts/${id}`, { status: 'False positive' })).status, 200, 'keeps the existing note');
    assert.equal((await post('/api/detections/suppressions', { alertId: id, reason: 'x' })).status, 400);
    const s = await (await post('/api/detections/suppressions', { alertId: id, reason: 'authorised pentest until Friday', days: 3 })).json();
    assert.equal((await (await fetch(`${base}/api/detections`)).json()).summary.suppressed, 1);
    assert.equal((await post(`/api/detections/suppressions/${s.id}/remove`, {})).status, 200);
    assert.equal((await post('/api/detections/suppressions/nope/remove', {})).status, 404);
  } finally { server.close(); }
});

test('Collectors page has a "Run collectors now" button that posts /api/collect with busy feedback', async () => {
  const { readFileSync } = await import('node:fs');
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /withBusy\(btn, 'Collecting… \(the TLS sweep can take a few minutes\)', async \(\) => \{\s*const r = await postJson\('\/api\/collect'\)/);
  assert.match(app, /\}, 'Run collectors now'\);/);
  assert.match(app, /collectorsHere\(\), collectNow\(\)/);
});
