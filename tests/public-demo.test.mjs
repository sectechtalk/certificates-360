// The read-only public demo: server mode (C360_READONLY=1) and the static GitHub Pages build.
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdtempSync, readFileSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { createApp, READ_ONLY_MESSAGE } from '../server/index.mjs';
import { authConfig, createAuth } from '../server/auth.mjs';
import { READ_ONLY_MESSAGE as CLIENT_MESSAGE } from '../public/auth.js';

const DEMO_ENV = { C360_DEMO: '1', C360_AUTH: 'demo', C360_READONLY: '1' };

function start(readOnly) {
  const auth = createAuth({ config: authConfig(readOnly ? DEMO_ENV : { C360_DEMO: '1', C360_AUTH: 'demo' }), log: () => {}, hostKey: () => 'a'.repeat(64) });
  const server = createApp({ inboxDir: os.tmpdir(), auth, renewalConfig: () => ({}), readOnly }).listen(0);
  return { server, base: `http://localhost:${server.address().port}` };
}

test('read-only mode: GET works, every change is refused with the demo message, banner says so', async () => {
  const { server, base } = start(true);
  try {
    assert.equal((await fetch(`${base}/api/inventory`)).status, 200);
    const health = await (await fetch(`${base}/api/health`)).json();
    assert.equal(health.readOnly, true);
    const me = await (await fetch(`${base}/auth/me`)).json();
    assert.equal(me.readOnly, true);
    assert.match(me.banner, /Public demo: fictional .*read only/);
    const h = { 'content-type': 'application/json', 'X-C360-Request': '1' };
    for (const [method, p] of [['POST', '/api/collect'], ['POST', '/api/renewals'], ['POST', '/api/tests/issuer/adcs'], ['POST', '/api/agents/register'],
      ['POST', '/api/renewals/0123456789abcdef/csr'], ['POST', '/csp-report'], ['PUT', '/api/inventory'], ['DELETE', '/api/agents']]) {
      const r = await fetch(`${base}${p}`, { method, headers: h, body: '{}' });
      assert.equal(r.status, 403, `${method} ${p}`);
      assert.equal((await r.json()).error, READ_ONLY_MESSAGE);
    }
    // No Trusted Types report endpoint in the public demo, so no report-only header either.
    assert.equal((await fetch(`${base}/`)).headers.get('content-security-policy-report-only'), null);
  } finally { server.close(); }
});

test('normal demo mode is not read only', async () => {
  const { server, base } = start(false);
  try {
    assert.equal((await (await fetch(`${base}/auth/me`)).json()).readOnly, false);
    const r = await fetch(`${base}/api/tests/issuer/nope`, { method: 'POST', headers: { 'content-type': 'application/json', 'X-C360-Request': '1' }, body: '{}' });
    assert.equal(r.status, 404);   // reached the route
  } finally { server.close(); }
});

test('browser and server give the same read-only message', () => {
  assert.equal(CLIENT_MESSAGE, READ_ONLY_MESSAGE);
});

test('static build: dashboard + frozen GET answers from the fictional data only', async () => {
  const { buildStaticDemo } = await import('../tools/build-static-demo.mjs');
  const out = path.join(mkdtempSync(path.join(os.tmpdir(), 'c360-site-')), 'site');
  try {
    const r = await buildStaticDemo(out);
    for (const f of ['index.html', 'app.js', 'auth.js', 'auth/me', 'api/health', 'api/inventory', 'api/renewals', 'api/agents', 'api/tests/scripts']) assert.ok(existsSync(path.join(out, f)), f);
    const inv = JSON.parse(readFileSync(path.join(out, 'api/inventory'), 'utf8'));
    assert.ok(inv.certificates.length > 5);
    assert.ok(r.certificates === inv.certificates.length);
    const names = inv.certificates.flatMap(c => [c.commonName, ...(c.dnsNames || [])]).filter(Boolean);
    assert.ok(names.every(n => /contoso\.example$|^Contoso |^Y[ER]\d$/.test(n)), `only fictional names: ${names.join(', ')}`);
    const me = JSON.parse(readFileSync(path.join(out, 'auth/me'), 'utf8'));
    assert.equal(me.readOnly, true);
    const health = JSON.parse(readFileSync(path.join(out, 'api/health'), 'utf8'));
    assert.equal(health.inbox, undefined);
    assert.equal(health.hostName, 'HOST01');
    // Nothing from a real site: every API answer stays inside documentation names and addresses.
    for (const f of ['api/inventory', 'api/renewals', 'api/health', 'auth/me']) {
      const body = readFileSync(path.join(out, f), 'utf8');
      assert.doesNotMatch(body, /\b(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+/, `${f}: no private addresses`);
    }
    assert.ok(!readdirSync(out).includes('.env'));
  } finally { rmSync(path.dirname(out), { recursive: true, force: true }); }
});
