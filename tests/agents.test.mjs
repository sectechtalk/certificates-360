process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, copyFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { createAgentStore } from '../server/agents.mjs';
import { createRenewalStore } from '../server/renewals.mjs';
import { createApp } from '../server/index.mjs';

const fx = n => new URL(`./fixtures/${n}`, import.meta.url);
const CSR = readFileSync(fx('renew.csr'), 'utf8');
const ISSUED = new X509Certificate(readFileSync(fx('renew-issued.pem')));
const THUMB = ISSUED.fingerprint.replace(/:/g, '').toLowerCase();
const tmp = () => mkdtemp(path.join(os.tmpdir(), 'c360-agent-'));
const KEY = 'a'.repeat(64), KEY2 = 'b'.repeat(64);

test('agent store: register is Pending, Trust opens it, a new key goes back to Pending, the key hash never leaves', async () => {
  const s = createAgentStore(await tmp());
  assert.throws(() => s.register({ computer: '..\\x', key: KEY }), /computer name/);
  assert.throws(() => s.register({ computer: 'HOST01', key: 'short' }), /64 hex/);
  const a = s.register({ computer: 'host01', key: KEY, version: '2' });
  assert.equal(a.status, 'Pending');
  assert.equal(a.computer, 'HOST01');
  assert.equal(a.keySha256, undefined);
  assert.equal(s.authenticate('HOST01', KEY2), null);
  assert.equal(s.authenticate('HOST01', KEY).status, 'Pending');
  assert.equal(s.trust('HOST01').status, 'Trusted');
  assert.equal(s.register({ computer: 'HOST01', key: KEY }).status, 'Trusted', 'same key again keeps the trust');
  const re = s.register({ computer: 'HOST01', key: KEY2 });
  assert.equal(re.status, 'Pending');
  assert.equal(re.replacedKey, true);
  assert.equal(s.authenticate('HOST01', KEY), null, 'old key stops at once');
  assert.equal(JSON.stringify(s.list()).includes('keySha256'), false);
  assert.deepEqual(s.remove('HOST01'), { removed: 'HOST01' });
  assert.equal(s.list().length, 0);
});

test('renewal agent API: pending agent gets nothing, trusted agent runs only its own computer\'s renewals end to end', async () => {
  const csrDir = await tmp(), inboxDir = await tmp();
  await writeFile(path.join(inboxDir, 'file-HOST.json'), JSON.stringify({ schema: 'c360.envelope/1', collector: 'file', host: 'HOST', collectedAt: new Date().toISOString(),
    certificates: [{ der: ISSUED.raw.toString('base64') }], keys: [] }));
  const renewals = createRenewalStore(csrDir, { inboxDir });
  const server = createApp({ inboxDir, renewals, agents: createAgentStore(csrDir), renewalConfig: () => ({}) }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const dash = { 'Content-Type': 'application/json', 'X-C360-Request': '1' };
  const agent = (name, key = KEY) => ({ 'Content-Type': 'application/json', 'X-C360-Agent': name, 'X-C360-Agent-Key': key });
  const call = (p, { method = 'GET', headers = {}, body } = {}) => fetch(`${base}${p}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  try {
    const id = (await (await call('/api/inventory')).json()).certificates[0].id;
    const mine = await (await call('/api/renewals', { method: 'POST', headers: dash, body: { certificateId: id, target: 'host01' } })).json();
    const other = await (await call('/api/renewals', { method: 'POST', headers: dash, body: { certificateId: id, target: 'host02' } })).json();

    // Register without the dashboard header: the agent key header passes the request guard.
    const reg = await call('/api/agents/register', { method: 'POST', headers: agent('HOST01'), body: { computer: 'HOST01', version: '1' } });
    assert.equal(reg.status, 201);
    assert.equal((await reg.json()).status, 'Pending');
    assert.equal((await (await call('/api/agent/status', { headers: agent('HOST01') })).json()).status, 'Pending');
    assert.equal((await call('/api/agent/status', { headers: agent('HOST01', KEY2) })).status, 403);
    assert.equal((await call('/api/agent/renewals', { headers: agent('HOST01') })).status, 403, 'Pending sees nothing');
    assert.equal((await call(`/api/renewals/${mine.renewal.id}/request`, { headers: agent('HOST01') })).status, 403);

    // Only the dashboard can trust it (an agent cannot trust itself).
    assert.equal((await call('/api/agents/HOST01/trust', { method: 'POST', headers: agent('HOST01') })).status, 403);
    assert.equal((await (await call('/api/agents/HOST01/trust', { method: 'POST', headers: dash })).json()).status, 'Trusted');
    const listed = await (await call('/api/agents')).json();
    assert.equal(listed.agents[0].status, 'Trusted');

    const work = await (await call('/api/agent/renewals', { headers: agent('HOST01') })).json();
    assert.deepEqual(work.renewals.map(r => r.id), [mine.renewal.id], 'host02 renewal is not offered to host01');
    assert.equal((await call(`/api/renewals/${other.renewal.id}/request`, { headers: agent('HOST01') })).status, 403);
    assert.equal((await call(`/api/renewals/${mine.renewal.id}/request`, { headers: agent('HOST01') })).status, 200);
    const sent = await call(`/api/renewals/${mine.renewal.id}/csr`, { method: 'POST', headers: agent('HOST01'), body: { csr: CSR } });
    assert.equal((await sent.json()).stage, 'Waiting for issuance');
    assert.equal((await call(`/api/renewals/${mine.renewal.id}/certificate`, { headers: agent('HOST01') })).status, 202);
    copyFileSync(fx('renew-issued.pem'), path.join(renewals.dir, `${mine.renewal.id}.cer`));
    assert.match(await (await call(`/api/renewals/${mine.renewal.id}/certificate`, { headers: agent('HOST01') })).text(), /BEGIN CERTIFICATE/);
    const done = await call(`/api/renewals/${mine.renewal.id}/installed`, { method: 'POST', headers: agent('HOST01'), body: { thumbprint: THUMB, computer: 'HOST01', provider: 'Microsoft Platform Crypto Provider', hasPrivateKey: true } });
    assert.equal((await done.json()).stage, 'Installed');
    assert.deepEqual((await (await call('/api/agent/renewals', { headers: agent('HOST01') })).json()).renewals, []);

    // Defender dispatch notes show on the renewal; the dashboard header is required.
    assert.equal((await call(`/api/renewals/${other.renewal.id}/dispatch`, { method: 'POST', headers: agent('HOST01'), body: { via: 'defender' } })).status, 403);
    const d = await (await call(`/api/renewals/${other.renewal.id}/dispatch`, { method: 'POST', headers: dash, body: { via: 'defender', status: 'Succeeded', action: 'act-1' } })).json();
    assert.equal(d.dispatch.at(-1).status, 'Succeeded');

    // Reinstall with a new key: back to Pending, old key refused.
    await call('/api/agents/register', { method: 'POST', headers: agent('HOST01', KEY2), body: { computer: 'HOST01' } });
    assert.equal((await call('/api/agent/renewals', { headers: agent('HOST01', KEY) })).status, 403);
    assert.equal((await call('/api/agents/HOST01/remove', { method: 'POST', headers: dash })).status, 200);
  } finally { server.close(); }
});
