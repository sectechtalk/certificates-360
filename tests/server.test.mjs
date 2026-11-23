process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server/index.mjs';

const L1 = new X509Certificate(readFileSync(new URL('./fixtures/leaf1.pem', import.meta.url))).raw.toString('base64');

test('serves inventory from the inbox, rejects bad files, never leaks DER in the list', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'c360-'));
  await writeFile(path.join(dir, 'file-TESTPC.json'), '\uFEFF' + JSON.stringify({ schema: 'c360.envelope/1', collector: 'file', host: 'TESTPC', collectedAt: new Date().toISOString(), certificates: [{ der: L1 }] }));
  await writeFile(path.join(dir, 'broken.json'), '{nope');
  const server = createApp({ inboxDir: dir }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${base}/api/inventory`)).json();
    assert.equal(inv.certificates.length, 1);
    assert.equal(inv.certificates[0].der, undefined);
    assert.equal(inv.certificates[0].hasDer, true);
    assert.equal(inv.rejected[0].file, 'broken.json');
    const pem = await fetch(`${base}/api/certificates/${encodeURIComponent(inv.certificates[0].id)}/pem`);
    assert.equal(pem.status, 200);
    assert.match(await pem.text(), /BEGIN CERTIFICATE/);
    const page = await fetch(`${base}/`);
    assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
  } finally { server.close(); }
});

test('collect endpoint runs the scheduler once and reports its result', async () => {
  const { createScheduler } = await import('../server/scheduler.mjs');
  const scheduler = createScheduler({ root: '/x', minutes: 0, sources: 'ct', run: async () => ({ code: 0, output: 'ct 4 0' }) });
  const server = createApp({ inboxDir: os.tmpdir(), scheduler }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const r = await (await fetch(`${base}/api/collect`, { method: 'POST', headers: { 'X-C360-Request': '1' } })).json();
    assert.equal(r.exitCode, 0);
    assert.equal((await (await fetch(`${base}/api/collect`)).json()).last.output, 'ct 4 0');
  } finally { server.close(); }
});
