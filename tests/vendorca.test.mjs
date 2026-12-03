// DigiCert CertCentral and Sectigo SCM collectors, against sample responses shaped like the vendors' published docs
// (tests/fixtures/vendorca/README.md). Not tested against a live account.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { collectDigicert, digicertSettings } from '../server/digicert.mjs';
import { collectSectigo, sectigoSettings, SECTIGO_TOKEN_URL } from '../server/sectigo.mjs';
import { firstPemAsDer } from '../server/vendorca.mjs';
import { buildInventory, validateEnvelope } from '../server/model.mjs';
import { createScheduler, splitSources } from '../server/scheduler.mjs';

const fx = n => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const LEAF = fx('leaf1.pem');
const NOW = new Date('2026-11-27T00:00:00Z');
const KEY = 'not-a-real-key';
const SECRET = 'not-a-real-password';
const res = (status, body, type = 'application/json') => ({ ok: status >= 200 && status < 300, status,
  text: async () => (typeof body === 'string' ? body : JSON.stringify(body)), headers: { get: () => type } });
const noWait = async () => {};

function recorder(handler) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url: String(url), method: init.method || 'GET', headers: init.headers || {}, body: init.body }); return handler(String(url), init); };
  return { calls, fetchImpl };
}

test('digicert: off with no API key, incomplete with a bad region, never reads a missing file as an error', () => {
  assert.equal(digicertSettings({}).mode, 'off');
  assert.equal(digicertSettings({ C360_DIGICERT_API_KEY_FILE: '/nonexistent/key' }).mode, 'off');
  const bad = digicertSettings({ C360_DIGICERT_API_KEY: KEY, C360_DIGICERT_REGION: 'asia' });
  assert.equal(bad.mode, 'incomplete');
  assert.match(bad.problems[0], /us or eu/);
  assert.equal(digicertSettings({ C360_DIGICERT_API_KEY: KEY, C360_DIGICERT_REGION: 'eu' }).base, 'https://certcentral.digicert.eu/services/v2');
});

test('digicert: lists issued and revoked orders, downloads the end-entity PEM, falls back to order info, GET only', async () => {
  const orders = JSON.parse(fx('vendorca/digicert-orders.json'));
  const { calls, fetchImpl } = recorder(url => {
    if (url.includes('/order/certificate?') && url.includes('status%5D=issued')) return res(200, orders);
    if (url.includes('/order/certificate?') && url.includes('status%5D=revoked')) return res(200, { orders: [], page: { total: 0, limit: 1000, offset: 0 } });
    if (url.endsWith('/certificate/2000001/download/format/pem_nointermediate')) return res(200, LEAF, 'application/x-pem-file');
    if (url.endsWith('/certificate/2000002/download/format/pem_nointermediate')) return res(404, { errors: [{ code: 'not_found', message: 'Certificate not found' }] });
    if (url.endsWith('/order/certificate/1000002')) return res(200, fx('vendorca/digicert-order-info.json'));
    return res(500, {});
  });
  const e = await collectDigicert({ env: { C360_DIGICERT_API_KEY: KEY, C360_HOST: 'HOST01' }, now: () => NOW, fetchImpl, wait: noWait });
  assert.deepEqual(validateEnvelope(e), []);
  assert.equal(e.collector, 'digicert');
  assert.equal(e.vendor.liveTested, false);
  assert.ok(calls.every(c => c.method === 'GET'), 'read-only: GET requests only');
  assert.ok(calls.every(c => c.url.startsWith('https://www.digicert.com/services/v2/')), 'US base URL by default');
  assert.ok(calls.every(c => c.headers['X-DC-DEVKEY'] === KEY), 'API key in the X-DC-DEVKEY header');
  assert.ok(!calls.some(c => c.url.includes(KEY)), 'API key never in a URL');
  assert.equal(e.certificates.length, 2);
  assert.equal(e.certificates[0].der, firstPemAsDer(LEAF));
  assert.equal(e.certificates[0].location, 'DigiCert CertCentral order 1000001');
  assert.equal(e.certificates[1].parsed.sha1, 'AB0123456789C0D1EF234AB56C7890DE12ABC3DE');
  assert.equal(e.vendor.skipped, 1, 'the pending order with no certificate is skipped');
  assert.deepEqual(e.errors, []);

  const inv = buildInventory([e], NOW);
  assert.equal(inv.summary.byProvider.DigiCert, 2, 'DigiCert is an issuing provider');
  const app = inv.certificates.find(c => c.commonName === 'app.example.test');
  assert.equal(app.provider, 'DigiCert');
  assert.equal(app.issued, true);
  assert.equal(inv.collectors[0].liveTested, false, 'the Collectors page can mark it as not live tested');
});

test('digicert: revoked orders are marked Revoked; 401 is one clear error that never shows the key', async () => {
  const revoked = { orders: [{ id: 7, certificate: { id: 70, common_name: 'app.example.test' }, status: 'revoked' }], page: { total: 1 } };
  const ok = recorder(url => (url.includes('status%5D=revoked') ? res(200, revoked) : url.includes('/download/') ? res(200, LEAF) : res(200, { orders: [], page: { total: 0 } })));
  const e = await collectDigicert({ env: { C360_DIGICERT_API_KEY: KEY }, now: () => NOW, fetchImpl: ok.fetchImpl, wait: noWait });
  assert.equal(e.certificates[0].status, 'Revoked');
  assert.equal(buildInventory([e], NOW).certificates[0].status, 'Revoked');

  const denied = recorder(() => res(401, { errors: [{ code: 'access_denied', message: `bad key ${KEY}` }] }));
  const d = await collectDigicert({ env: { C360_DIGICERT_API_KEY: KEY }, now: () => NOW, fetchImpl: denied.fetchImpl, wait: noWait });
  assert.equal(d.certificates.length, 0);
  assert.equal(d.errors.length, 1);
  assert.match(d.errors[0], /HTTP 401.*API key refused/);
  assert.ok(!JSON.stringify(d).includes(KEY), 'the API key never reaches the envelope');
});

test('digicert: waits and retries once on HTTP 429, and pages with offset and limit', async () => {
  let n = 0, waited = 0;
  const page1 = { orders: Array.from({ length: 1000 }, (_, i) => ({ id: i + 1, certificate: { id: null } })), page: { total: 1001 } };
  const page2 = { orders: [{ id: 1001, certificate: { id: null } }], page: { total: 1001 } };
  const { calls, fetchImpl } = recorder(url => {
    if (url.includes('status%5D=issued') && url.includes('offset=0')) return ++n === 1 ? res(429, { errors: [{ code: 'request_limit_exceeded' }] }) : res(200, page1);
    if (url.includes('status%5D=issued') && url.includes('offset=1000')) return res(200, page2);
    return res(200, { orders: [], page: { total: 0 } });
  });
  const e = await collectDigicert({ env: { C360_DIGICERT_API_KEY: KEY }, now: () => NOW, fetchImpl, wait: async ms => { if (ms > 1000) waited++; } });
  assert.equal(waited, 1);
  assert.equal(e.vendor.orders, 1001);
  assert.ok(calls.some(c => c.url.includes('offset=1000&limit=1000')));
  assert.deepEqual(e.errors, []);
});

test('sectigo: settings pick OAuth or header login, report what is missing, and stay off with no secret', () => {
  assert.equal(sectigoSettings({}).mode, 'off');
  assert.equal(sectigoSettings({ C360_SECTIGO_INSTANCE: 'enterprise', C360_SECTIGO_CLIENT_ID: 'cid' }).mode, 'off', 'no secret = off');
  const o = sectigoSettings({ C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_INSTANCE: 'Enterprise', C360_SECTIGO_CLIENT_ID: 'cid' });
  assert.equal(o.mode, 'oauth');
  assert.equal(o.base, 'https://admin.enterprise.sectigo.com');
  const h = sectigoSettings({ C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_LOGIN: 'api-reader', C360_SECTIGO_CUSTOMER_URI: 'contoso' });
  assert.equal(h.mode, 'header');
  assert.equal(h.base, 'https://cert-manager.com');
  assert.equal(sectigoSettings({ C360_SECTIGO_SECRET: SECRET }).mode, 'incomplete');
  assert.match(sectigoSettings({ C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_LOGIN: 'x' }).problems[0], /CUSTOMER_URI/);
  assert.match(sectigoSettings({ C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_CLIENT_ID: 'cid' }).problems[0], /INSTANCE/);
});

test('sectigo (OAuth): token by client credentials, lists by status with filter/page/size, collects x509CO, read-only', async () => {
  const list = fx('vendorca/sectigo-list.json');
  const { calls, fetchImpl } = recorder((url, init) => {
    if (url === SECTIGO_TOKEN_URL) return res(200, { access_token: 'tok-1', expires_in: 300 });
    if (url.includes('/api/ssl/v3?') && url.includes('status%3DIssued')) return res(200, list);
    if (url.includes('/api/ssl/v3?')) return res(200, []);
    if (url.endsWith('/api/ssl/v2/collect/4001?format=x509CO')) return res(200, LEAF, 'application/octet-stream');
    if (url.endsWith('/api/ssl/v2/collect/4002?format=x509CO')) return res(404, { code: -1, description: 'Certificate not found' });
    return res(500, {});
  });
  const env = { C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_INSTANCE: 'enterprise', C360_SECTIGO_CLIENT_ID: 'cid', C360_HOST: 'HOST01' };
  const e = await collectSectigo({ env, now: () => NOW, fetchImpl, wait: noWait });
  assert.deepEqual(validateEnvelope(e), []);
  const [tok, ...rest] = calls;
  assert.equal(tok.method, 'POST');
  assert.equal(new URLSearchParams(tok.body).get('grant_type'), 'client_credentials');
  assert.ok(rest.every(c => c.method === 'GET' && c.url.startsWith('https://admin.enterprise.sectigo.com/api/ssl/')), 'after sign-in: GET only, on the instance host');
  assert.ok(rest.every(c => c.headers.Authorization === 'Bearer tok-1'));
  assert.deepEqual(rest.filter(c => c.url.includes('/v3?')).map(c => decodeURIComponent(c.url.match(/filter=([^&]+)/)[1])), ['status=Issued', 'status=Revoked', 'status=Expired']);
  assert.ok(rest[0].url.includes('page=0&size=200'));
  assert.equal(e.certificates.length, 1);
  assert.equal(e.certificates[0].location, 'Sectigo SCM certificate 4001');
  assert.equal(e.errors.length, 1);
  assert.match(e.errors[0], /certificate 4002: download HTTP 404: -1 Certificate not found/);
  const inv = buildInventory([e], NOW);
  assert.equal(inv.certificates[0].provider, 'Sectigo');
});

test('sectigo (header login): login/password/customerUri headers, nothing secret in URLs or errors, 429 waits once', async () => {
  let n = 0, waited = 0;
  const { calls, fetchImpl } = recorder(url => {
    if (url.includes('status%3DIssued')) return ++n === 1 ? res(429, { code: -53, description: 'Request count exceeded rate limit 60/minute' }) : res(200, [{ sslId: 9 }]);
    if (url.includes('/api/ssl/v3?')) return res(200, []);
    if (url.includes('/collect/9')) return res(401, { code: -16, description: `Unknown user ${SECRET}` });
    return res(500, {});
  });
  const env = { C360_SECTIGO_SECRET: SECRET, C360_SECTIGO_LOGIN: 'api-reader', C360_SECTIGO_CUSTOMER_URI: 'contoso' };
  const e = await collectSectigo({ env, now: () => NOW, fetchImpl, wait: async ms => { if (ms > 1000) waited++; } });
  assert.equal(waited, 1);
  assert.ok(calls.every(c => c.url.startsWith('https://cert-manager.com/api/ssl/') && c.method === 'GET'));
  assert.ok(calls.every(c => c.headers.login === 'api-reader' && c.headers.password === SECRET && c.headers.customerUri === 'contoso'));
  assert.ok(!calls.some(c => c.url.includes(SECRET)));
  assert.ok(!JSON.stringify(e).includes(SECRET), 'the password never reaches the envelope');
  assert.match(e.errors[0], /HTTP 401/);
});

test('scheduler: digicert and sectigo run in Node, not PowerShell, and are in the default sources', async () => {
  assert.deepEqual(splitSources('ct,digicert,sectigo'), { entra: false, keyvault: false, awscloud: false, gcpcloud: false, detections: false, digicert: true, sectigo: true, pwsh: 'ct' });
  const ran = [];
  const s = createScheduler({ root: '/x', minutes: 0, sources: 'digicert,sectigo', run: async () => { ran.push('pwsh'); return { code: 0, output: '' }; },
    runVendorCa: async (root, id) => { ran.push(id); return `${id}: off`; } });
  const last = await s.collect('manual');
  assert.deepEqual(ran, ['digicert', 'sectigo']);
  assert.match(last.output, /digicert: off\nsectigo: off/);
  assert.match(createScheduler({ root: '/x', minutes: 0 }).state.sources, /digicert,sectigo/);
  assert.match(readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8'), /C360_COLLECT_SOURCES=[^\s]*digicert,sectigo/);
});

test('compose and host setup carry the two secrets as Docker secret files, never values', () => {
  const compose = readFileSync(new URL('../compose.yaml', import.meta.url), 'utf8');
  assert.match(compose, /- digicert_api_key/);
  assert.match(compose, /- sectigo_secret/);
  const init = readFileSync(new URL('../scripts/Initialize-C360Host.ps1', import.meta.url), 'utf8');
  assert.match(init, /digicert-api-key/);
  assert.match(init, /sectigo-secret/);
});
