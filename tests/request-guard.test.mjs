process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import { createApp } from '../server/index.mjs';
import { isAllowedHost, hostName, configuredHosts } from '../server/request-guard.mjs';

test('host names: localhost and IP addresses pass, other DNS names need C360_ALLOWED_HOSTS', () => {
  for (const h of ['localhost:3360', '127.0.0.1:3360', '192.0.2.31:3360', '[::1]:3360', 'LOCALHOST']) assert.ok(isAllowedHost(h), h);
  for (const h of ['', 'evil.example', 'evil.example:3360', '127.0.0.1.evil.example', '999.1.1.1', 'localhost.evil.example']) assert.ok(!isAllowedHost(h), h);
  assert.ok(isAllowedHost('c360.contoso.example:3360', ['c360.contoso.example']));
  assert.equal(hostName('[::1]:3360'), '[::1]');
  assert.deepEqual(configuredHosts({ env: { C360_ALLOWED_HOSTS: 'a.contoso.example, b.contoso.example' }, serverUrl: 'http://192.0.2.31:3360' }),
    ['a.contoso.example', 'b.contoso.example', '192.0.2.31:3360']);
});

// fetch() always sends the real Host, so a raw http.request is used to forge Host and Origin.
function call(port, { method = 'GET', path = '/api/health', headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', reject); req.end(method === 'GET' ? undefined : '{}');
  });
}

test('the server blocks DNS rebinding and cross-site writes, and still answers its own pages and tools', async () => {
  const scheduler = { state: { enabled: true }, collect: async () => ({ ok: true }) };
  const server = createApp({ inboxDir: os.tmpdir(), scheduler, renewalConfig: () => ({}) }).listen(0);
  const port = server.address().port;
  try {
    // DNS rebinding: an attacker's name pointed at 127.0.0.1.
    assert.equal(await call(port, { headers: { Host: `rebind.evil.example:${port}` } }), 403);
    assert.equal(await call(port, { path: '/api/inventory', headers: { Host: `rebind.evil.example:${port}` } }), 403);
    assert.equal(await call(port, { headers: { Host: `localhost:${port}` } }), 200);
    // A cross-site form post: no custom header, foreign Origin.
    const json = { 'Content-Type': 'application/json' };
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `localhost:${port}`, Origin: 'https://evil.example' } }), 403);
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `localhost:${port}`, Origin: 'https://evil.example', 'X-C360-Request': '1' } }), 403);
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `localhost:${port}`, Origin: 'null', 'X-C360-Request': '1' } }), 403);
    // No custom header (a form or sendBeacon) is refused even without an Origin.
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `localhost:${port}` } }), 403);
    assert.equal(await call(port, { method: 'POST', path: '/api/renewals/0123456789abcdef/cancel', headers: { ...json, Host: `localhost:${port}` } }), 403);
    assert.equal(await call(port, { method: 'POST', path: '/api/tests/issuer/adcs', headers: { ...json, Host: `localhost:${port}` } }), 403);
    // The dashboard (same Origin + header) and the README command (header, no Origin) work.
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `localhost:${port}`, Origin: `http://localhost:${port}`, 'X-C360-Request': '1' } }), 200);
    assert.equal(await call(port, { method: 'POST', path: '/api/collect', headers: { ...json, Host: `127.0.0.1:${port}`, 'X-C360-Request': '1' } }), 200);
    // Request-C360Renewal.ps1 on another PC: LAN IP Host, token header; it reaches the route (403 there = wrong token, from the route).
    assert.equal(await call(port, { method: 'POST', path: '/api/renewals/0123456789abcdef/csr', headers: { ...json, Host: `192.0.2.31:${port}`, 'X-C360-Token': 'f'.repeat(64) } }), 403);
    assert.equal(await call(port, { headers: { Host: `192.0.2.31:${port}` } }), 200);
  } finally { server.close(); }
});

test('the dashboard sends X-C360-Request on every POST', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const posts = src.match(/method: 'POST'[^\n]*/g) || [];
  assert.ok(posts.length >= 4);
  for (const p of posts) assert.match(p, /'X-C360-Request': '1'/);
});
