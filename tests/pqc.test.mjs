// PQC readiness (NSA PP-26-4956 / CNSA 2.0): the raw TLS probe, the algorithm classes, endpoint and provider grades,
// provider detection from the inventory and environment, and the /api/pqc routes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { clientHello, parseServerAnswer, probeEndpoint } from '../server/tlsprobe.mjs';
import { classifyAlgorithm, gradeEndpoint, gradeProvider, configuredProviders, serviceEndpoints, lunaServer, runPqcScan, pqcView, scanTargets, CATALOG } from '../server/pqc.mjs';
import { createApp } from '../server/index.mjs';

const HRR = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

// A ServerHello / HelloRetryRequest record as a server would send it.
function serverHello({ random = '00'.repeat(32), version = 0x0303, suite = 0x1302, exts = [] }) {
  const e = Buffer.concat(exts.map(([t, d]) => Buffer.concat([Buffer.from([t >> 8, t & 255, d.length >> 8, d.length & 255]), d])));
  const body = Buffer.concat([Buffer.from([version >> 8, version & 255]), Buffer.from(random, 'hex'), Buffer.from([0]), Buffer.from([suite >> 8, suite & 255, 0]), Buffer.from([e.length >> 8, e.length & 255]), e]);
  const hs = Buffer.concat([Buffer.from([2, 0, body.length >> 8, body.length & 255]), body]);
  return Buffer.concat([Buffer.from([22, 3, 3, hs.length >> 8, hs.length & 255]), hs]);
}

test('ClientHello: TLS 1.3 offers one group with an EMPTY key_share and supported_versions 1.3; SNI only for names', () => {
  const h = clientHello({ host: 'example.test', version: 0x0304, suites: [0x1302], groups: [0x11ed] });
  assert.equal(h[0], 22);
  assert.equal(h.readUInt16BE(3), h.length - 5);
  assert.equal(h[5], 1, 'handshake type ClientHello');
  assert.ok(h.includes(Buffer.from('example.test')));
  assert.ok(h.includes(Buffer.from([0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x11, 0xed])), 'supported_groups = SecP384r1MLKEM1024 only');
  assert.ok(h.includes(Buffer.from([0x00, 0x33, 0x00, 0x02, 0x00, 0x00])), 'key_share with an empty list');
  assert.ok(h.includes(Buffer.from([0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04])), 'supported_versions = TLS 1.3');
  const ip = clientHello({ host: '192.0.2.7', version: 0x0303, suites: [0xc02c] });
  assert.ok(!ip.includes(Buffer.from('192.0.2.7')), 'no SNI for an IP address');
  assert.ok(!ip.includes(Buffer.from([0x00, 0x2b])), 'TLS 1.2 hello has no supported_versions');
});

test('parseServerAnswer: HelloRetryRequest with selected group, ServerHello version from supported_versions, alerts, partial data', () => {
  const hrr = parseServerAnswer(serverHello({ random: HRR, exts: [[43, Buffer.from([3, 4])], [51, Buffer.from([0x11, 0xec])]] }));
  assert.deepEqual(hrr, { kind: 'hello', hrr: true, version: 0x0304, suite: 0x1302, group: 0x11ec });
  const sh12 = parseServerAnswer(serverHello({ suite: 0xc030 }));
  assert.equal(sh12.version, 0x0303); assert.equal(sh12.hrr, false); assert.equal(sh12.suite, 0xc030);
  assert.deepEqual(parseServerAnswer(Buffer.from([21, 3, 3, 0, 2, 2, 40])), { kind: 'alert', level: 2, description: 40 });
  const whole = serverHello({});
  assert.equal(parseServerAnswer(whole.subarray(0, 20)), null, 'waits for the whole record');
});

test('algorithm classes follow CNSA 2.0 / CNSA 1.0 (CNSS Policy 15) and the NSA advisory', () => {
  for (const [a, c] of [['ML-DSA-87', 'cnsa2'], ['ML_KEM_1024', 'cnsa2'], ['LMS', 'cnsa2'], ['ML-DSA-65', 'pqc'], ['ML-DSA-44', 'pqc'], ['SLH-DSA', 'pqc'],
    ['RSA 4096', 'cnsa1'], ['RSA 3072', 'cnsa1'], ['EC P-384', 'cnsa1'], ['EC P-521', 'cnsa1'], ['RSA 2048', 'legacy'], ['EC P-256', 'legacy'], ['ED25519', 'legacy'], [null, 'unknown']]) {
    assert.equal(classifyAlgorithm(a), c, a);
  }
});

test('endpoint grades: CNSA 2.0 ready, hybrid, classical (no ML-KEM), legacy (TLS 1.0 / broken suites), no answer', () => {
  const base = { reachable: true, versions: { 'TLS 1.0': false, 'TLS 1.1': false, 'TLS 1.2': true, 'TLS 1.3': true }, suites13: ['TLS_AES_256_GCM_SHA384'], suites12: ['ECDHE-ECDSA-AES256-GCM-SHA384'] };
  const cnsa = gradeEndpoint({ ...base, groups: ['SecP384r1MLKEM1024', 'secp384r1'], certificate: { keyAlgorithm: 'EC P-384' } });
  assert.equal(cnsa.level, 'CNSA 2.0 ready'); assert.equal(cnsa.grade, 'ok');
  const hybrid = gradeEndpoint({ ...base, groups: ['X25519MLKEM768', 'x25519', 'secp256r1'] });
  assert.equal(hybrid.level, 'Post-quantum hybrid');
  assert.ok(hybrid.findings.some(f => /x25519, secp256r1: not CNSA/.test(f.text)));
  const classical = gradeEndpoint({ ...base, groups: ['x25519'], certificate: { keyAlgorithm: 'RSA 2048' } });
  assert.equal(classical.level, 'Classical'); assert.equal(classical.grade, 'warn');
  assert.ok(classical.findings.some(f => /No ML-KEM key exchange/.test(f.text)));
  assert.ok(classical.findings.some(f => /RSA 2048: below CNSA 1.0/.test(f.text)));
  const legacy = gradeEndpoint({ ...base, versions: { ...base.versions, 'TLS 1.0': true, 'TLS 1.3': false }, groups: [], suites12: ['RSA-3DES-EDE-CBC-SHA'] });
  assert.equal(legacy.level, 'Legacy'); assert.equal(legacy.grade, 'bad');
  assert.ok(legacy.findings.some(f => /No TLS 1.3/.test(f.text)));
  assert.ok(legacy.findings.some(f => /No CNSA 1.0 suite/.test(f.text)));
  assert.equal(gradeEndpoint({ reachable: false, error: 'ETIMEDOUT' }).level, 'No answer');
  assert.equal(gradeEndpoint(null).level, 'Not checked');
});

const inv = () => ({
  collectors: [{ collector: 'luna' }, { collector: 'ct' }, { collector: 'tlsscan' }],
  adcs: {
    cas: [{ name: 'Contoso Issuing CA', dnsHostName: 'ca01.contoso.example', domain: 'contoso.example' }],
    health: { forests: [{ forest: 'contoso.example', ca: 'ca01.contoso.example\\Contoso Issuing CA', hierarchy: [
      { name: 'Contoso Root CA', role: 'Root', keyAlgorithm: 'RSA', keySize: 2048, offline: true }, { name: 'Contoso Issuing CA', role: 'Issuing', keyAlgorithm: 'RSA', keySize: 4096 }] }] }
  },
  keys: [{ store: 'luna:part1', algorithm: 'RSA 2048' }, { store: 'luna:part1', algorithm: 'EC P-384' }],
  certificates: [
    { provider: 'AD CS', keyAlgorithm: 'RSA 2048', issuerCommonName: 'Contoso Issuing CA', observations: [{ collector: 'tlsscan', target: '192.0.2.10:443' }], commonName: 'web01.contoso.example' },
    { provider: "Let's Encrypt", keyAlgorithm: 'EC P-256', observations: [], sources: ['ct'], dnsNames: ['www.contoso.example', '*.contoso.example'] },
    { provider: "Let's Encrypt", keyAlgorithm: 'EC P-256', observations: [], sources: ['ct'], status: 'Expired', dnsNames: ['old.contoso.example'] },
    { provider: "Let's Encrypt", keyAlgorithm: 'RSA 4096', observations: [], sources: ['ct'] },
    { provider: 'AD CS', keyAlgorithm: 'RSA 1024', platform: true, observations: [] }
  ]
});

test('providers: AD CS forests with CA keys and web enrollment host, Let\'s Encrypt, Luna (server from Chrystoki.conf), Key Vault, AWS, Google; DigiCert and Sectigo shown as off', () => {
  const env = { C360_KEYVAULTS: 'kv-app-prod', C360_AWS_REGIONS: 'us-east-1', C360_LUNA_CLIENT: '/opt/luna' };
  const read = f => { assert.equal(f, path.join('/opt/luna', 'Chrystoki.conf')); return 'REST = {\n ServerName = na.hsm.example.net;\n ServerPort = 443;\n}'; };
  assert.equal(lunaServer(env, read), 'na.hsm.example.net');
  assert.equal(lunaServer({}, read), null);
  const rows = configuredProviders(inv(), env, { luna: lunaServer(env, read) });
  const by = Object.fromEntries(rows.map(r => [r.id, r]));
  assert.deepEqual(rows.map(r => r.id), ['adcs', 'letsencrypt', 'luna', 'keyvault', 'aws', 'digicert', 'sectigo']);
  assert.equal(by.adcs.name, 'AD CS: contoso.example');
  assert.deepEqual(by.adcs.endpoints.map(e => e.host), ['ca01.contoso.example']);
  assert.equal(by.adcs.issued.length, 1, 'platform certificates are not counted');
  assert.deepEqual(by.luna.endpoints.map(e => e.host), ['na.hsm.example.net']);
  assert.deepEqual(by.keyvault.endpoints.map(e => e.host), ['kv-app-prod.vault.azure.net']);
  assert.deepEqual(by.aws.endpoints.map(e => e.host), ['acm.us-east-1.amazonaws.com']);
  assert.equal(by.digicert.off, true);
  const r = gradeProvider(by.adcs);
  assert.equal(r.best, 'cnsa2', 'AD CS can issue ML-DSA-87');
  assert.ok(r.findings.some(f => /Root Contoso Root CA: RSA 2048/.test(f.text) && f.sev === 'warn'));
  assert.ok(r.findings.some(f => /1 certificate\(s\).*below CNSA 1.0/.test(f.text)));
  assert.equal(gradeProvider(by.letsencrypt).best, 'cnsa1', "Let's Encrypt: no PQC yet, best is RSA 4096 / P-384");
  for (const c of Object.values(CATALOG)) assert.match(c.source, /^https:\/\//, 'every catalog entry names its source');
});

test('services: TLS sweep targets, names on live public certificates, plus pqc.endpoints from the config, deduplicated, bad names dropped', () => {
  const s = serviceEndpoints(inv(), [{ host: 'c360.contoso.example', port: 3443, label: 'c360' }, { host: '192.0.2.10', port: 443 }, { host: 'bad host;rm', port: 1 }]);
  assert.deepEqual(s.map(e => `${e.host}:${e.port}`), ['192.0.2.10:443', 'c360.contoso.example:3443', 'www.contoso.example:443'], 'live public names only, no wildcard, no expired');
});

test('view: summary counts endpoints by level, certificates below CNSA 1.0 and CA keys below the root rule', async () => {
  const scan = await runPqcScan([{ host: '192.0.2.10', port: 443 }, { host: 'ca01.contoso.example', port: 443 }], {
    probe: async (host, port) => (host === '192.0.2.10'
      ? { target: `${host}:${port}`, reachable: true, versions: { 'TLS 1.2': true, 'TLS 1.3': true }, groups: ['X25519MLKEM768'], suites13: ['TLS_AES_256_GCM_SHA384'], suites12: ['ECDHE-RSA-AES256-GCM-SHA384'] }
      : { target: `${host}:${port}`, reachable: false, error: 'ENOTFOUND' }),
    peer: async () => ({ keyAlgorithm: 'RSA 2048' }), now: () => new Date('2026-12-03T00:00:00Z')
  });
  assert.equal(scan.results['192.0.2.10:443'].certificate.keyAlgorithm, 'RSA 2048');
  const v = pqcView(inv(), scan, { env: {}, luna: null });
  assert.equal(v.summary.hybrid, 1);
  assert.equal(v.summary.noAnswer, 1);
  assert.equal(v.summary.belowCnsa1, 3, 'RSA 2048 and two P-256 (the platform RSA 1024 is out of scope)');
  assert.equal(v.summary.caBelowRule, 1);
  assert.equal(v.actions.length, 6);
  assert.ok(scanTargets(inv(), { env: {}, luna: null }).some(t => t.host === 'acme-v02.api.letsencrypt.org'));
});

// A live probe against Node's own TLS server (OpenSSL 3.5+ has the ML-KEM groups).
// The throwaway key and certificate are made at test time (no private key is ever committed).
let mlkem = true;
try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); } catch { mlkem = false; }
function throwawayCert() {
  const d = mkdtempSync(path.join(tmpdir(), 'c360-pqc-cert-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384', '-nodes', '-keyout', path.join(d, 'k.pem'), '-out', path.join(d, 'c.pem'), '-days', '1', '-subj', '/CN=localhost'], { stdio: 'ignore' });
    return { key: readFileSync(path.join(d, 'k.pem')), cert: readFileSync(path.join(d, 'c.pem')) };
  } catch { return null; }
}
const pair = mlkem ? throwawayCert() : null;
test('live probe: finds TLS 1.2/1.3, the exact groups offered (ML-KEM hybrids included) and the suites', { skip: !mlkem ? 'this OpenSSL has no ML-KEM' : !pair && 'no openssl to make a test certificate' }, async () => {
  const { key, cert } = pair;
  const run = async ecdhCurve => {
    const srv = tls.createServer({ key, cert, ecdhCurve, minVersion: 'TLSv1.2' }, s => s.end());
    srv.on('tlsClientError', () => {});
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    try { return await probeEndpoint('127.0.0.1', srv.address().port, { timeoutMs: 2000 }); } finally { srv.close(); }
  };
  const a = await run('SecP384r1MLKEM1024:P-384');
  assert.equal(a.reachable, true);
  assert.deepEqual(a.versions, { 'TLS 1.3': true, 'TLS 1.0': false, 'TLS 1.1': false, 'TLS 1.2': true });
  assert.deepEqual(a.groups, ['SecP384r1MLKEM1024', 'secp384r1']);
  assert.ok(a.suites13.includes('TLS_AES_256_GCM_SHA384'));
  assert.equal(gradeEndpoint(a).level, 'CNSA 2.0 ready');
  const b = await run('X25519:P-256');
  assert.deepEqual(b.groups, ['secp256r1', 'x25519']);
  assert.equal(gradeEndpoint(b).level, 'Classical');
});

test('API: GET /api/pqc shows the view; POST /api/pqc/scan runs the check (custom header required) and keeps it', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'c360-pqc-')), inbox = path.join(dir, 'inbox');
  mkdirSync(inbox);
  let calls = 0;
  const pqcScan = async (targets, { now }) => { calls++; return { at: now().toISOString(), results: Object.fromEntries(targets.map(t => [`${t.host}:${t.port}`, { reachable: false, error: 'test' }])) }; };
  const app = createApp({ inboxDir: inbox, proofsDir: dir, pqcScan, pqcConfig: () => ({ endpoints: [{ host: 'svc.contoso.example', port: 443 }] }),
    auth: { router: (req, res, next) => { req.c360User = { name: 'Dana' }; next(); }, config: {}, showDetails: () => true } });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise(r => srv.once('listening', r));
  const base = `http://127.0.0.1:${srv.address().port}`, H = { Host: `localhost:${srv.address().port}` };
  try {
    const before = await (await fetch(`${base}/api/pqc`, { headers: H })).json();
    assert.equal(before.scannedAt, null);
    assert.equal(before.services[0].level, 'Not checked');
    assert.equal((await fetch(`${base}/api/pqc/scan`, { method: 'POST', headers: H })).status, 403, 'no X-C360-Request header');
    const after = await (await fetch(`${base}/api/pqc/scan`, { method: 'POST', headers: { ...H, 'X-C360-Request': '1' } })).json();
    assert.equal(calls, 1);
    assert.ok(after.scannedAt);
    assert.equal(after.services[0].level, 'No answer');
    assert.ok(JSON.parse(readFileSync(path.join(dir, 'pqc-scan.json'), 'utf8')).results['svc.contoso.example:443']);
  } finally { srv.close(); }
});

test('page: PQC readiness in the menu under Hardening, its button runs through withBusy', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8'), app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(html, /href="#pqc" data-tab="pqc"><span data-nav-icon="lock-keyhole"><\/span>PQC readiness/);
  assert.match(app, /withBusy\(e\.currentTarget, 'Checking TLS endpoints…'/);
  assert.match(app, /pqc: renderPqc/);
});

test("c360's own https offers the ML-KEM hybrids first when OpenSSL has them, and keeps them on certificate reload", async () => {
  const { tlsGroups, createTlsReloader, PQ_GROUPS } = await import('../server/index.mjs');
  assert.deepEqual(tlsGroups(() => {}), { ecdhCurve: PQ_GROUPS });
  assert.deepEqual(tlsGroups(() => { throw new Error('unknown group'); }), {}, 'older OpenSSL: Node defaults');
  assert.match(PQ_GROUPS, /^SecP384r1MLKEM1024:X25519MLKEM768:/);
  const contexts = [];
  let n = 1;
  const r = createTlsReloader({ cert: 'c', key: 'k', read: f => `${f}${n}`, stat: () => ({ mtimeMs: n, size: 1 }), log: () => {}, extra: { ecdhCurve: PQ_GROUPS } });
  assert.equal(r.load().ecdhCurve, PQ_GROUPS);
  n = 2;
  r.reloadIfChanged({ setSecureContext: c => contexts.push(c) });
  assert.equal(contexts[0].ecdhCurve, PQ_GROUPS);
});
