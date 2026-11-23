process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, copyFileSync, existsSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { csrInfo } from '../server/pkix.mjs';
import { createRenewalStore, submitCommands, validTarget, caChain } from '../server/renewals.mjs';
import { buildInventory } from '../server/model.mjs';
import { loadInbox } from '../server/store.mjs';
import { createApp } from '../server/index.mjs';

const fx = n => new URL(`./fixtures/${n}`, import.meta.url);
const CSR = readFileSync(fx('renew.csr'), 'utf8');
const ISSUED = new X509Certificate(readFileSync(fx('renew-issued.pem')));
const THUMB = ISSUED.fingerprint.replace(/:/g, '').toLowerCase();
const OLD = { id: 'sha256:old', commonName: 'web01.contoso.example', dnsNames: ['web01.contoso.example'], issuer: 'CN=Renewal Fixture CA', keyAlgorithm: 'RSA 2048', notAfter: '2026-12-01T00:00:00Z' };
const tmp = () => mkdtemp(path.join(os.tmpdir(), 'c360-renew-'));

test('csrInfo reads the name, DNS names and key, and checks the signature', () => {
  const c = csrInfo(CSR);
  assert.equal(c.signatureOk, true);
  assert.equal(c.commonName, 'web01.contoso.example');
  assert.deepEqual(c.dnsNames, ['web01.contoso.example']);
  assert.equal(c.keyAlgorithm, 'RSA 2048');
  const tampered = Buffer.from(c.der); tampered[tampered.length - 5] ^= 1;
  assert.equal(csrInfo(tampered).signatureOk, false);
});

test('validTarget accepts computer names only', () => {
  assert.equal(validTarget('web01'), true);
  assert.equal(validTarget('..\\x'), false);
  assert.equal(validTarget('a b'), false);
});

test('renewal walks Waiting for CSR -> Waiting for issuance -> Issued -> Installed and closes the loop in the inventory', async () => {
  const csrDir = await tmp(), inboxDir = await tmp();
  const store = createRenewalStore(csrDir, { inboxDir });
  const { renewal, token } = store.create(OLD, { target: 'web01' });
  assert.equal(renewal.stage, 'Waiting for CSR');
  assert.equal(renewal.tokenSha256, undefined, 'token hash never leaves the store');
  assert.equal(store.request(renewal.id, 'f'.repeat(64)), null);
  assert.equal(store.request(renewal.id, token).commonName, 'web01.contoso.example');
  assert.throws(() => store.acceptCsr(renewal.id, 'f'.repeat(64), CSR), /wrong token/);
  assert.throws(() => store.acceptCsr(renewal.id, token, 'nope'), /not a valid CSR/);
  // Windows PowerShell 5.1 sends Get-Content strings as { value, PSPath, ... }: accepted.
  assert.equal(store.acceptCsr(renewal.id, token, { value: CSR, PSPath: 'x' }).stage, 'Waiting for issuance');
  assert.throws(() => store.acceptCsr(renewal.id, token, CSR), /already has its CSR/);
  assert.equal(store.certificatePem(renewal.id, token), '');
  assert.match(submitCommands(store.get(renewal.id))[0].cmd, new RegExp(`Submit-C360Renewal\\.ps1 -Id ${renewal.id}$`));
  assert.match(submitCommands(store.get(renewal.id), { adcs: { config: 'CA01\\Lab CA', template: 'Machine' } })[0].cmd, /-CaConfig "CA01\\Lab CA" -Template Machine$/);
  // A certificate for another key is refused.
  copyFileSync(fx('rca.pem'), path.join(store.dir, `${renewal.id}.cer`));
  assert.match(store.get(renewal.id).problem, /does not carry the CSR's public key/);
  copyFileSync(fx('renew-issued.pem'), path.join(store.dir, `${renewal.id}.cer`));
  assert.equal(store.get(renewal.id).stage, 'Issued');
  assert.match(store.certificatePem(renewal.id, token), /BEGIN CERTIFICATE/);
  // The CA chain Submit-C360Renewal.ps1 saves next to it feeds caChain.
  assert.deepEqual(store.chainDers(renewal.id), []);
  copyFileSync(fx('rca.pem'), path.join(store.dir, `${renewal.id}.chain.pem`));
  assert.equal(caChain(store.issuedCert(renewal.id, token), store.chainDers(renewal.id))[0].root, true);
  assert.throws(() => store.markInstalled(renewal.id, token, { thumbprint: 'ab' }), /not the issued certificate/);
  assert.throws(() => store.markInstalled(renewal.id, token, { thumbprint: THUMB, computer: 'HOST01' }), /installed on HOST01/);
  const done = store.markInstalled(renewal.id, token, { thumbprint: THUMB.toUpperCase(), store: 'Cert:\\LocalMachine\\My', provider: 'Microsoft Platform Crypto Provider', hasPrivateKey: true });
  assert.equal(done.stage, 'Installed');
  assert.ok(existsSync(path.join(inboxDir, 'renewal-WEB01.json')));
  const { envelopes, rejected } = await loadInbox(inboxDir);
  assert.deepEqual(rejected, []);
  const inv = buildInventory(envelopes, new Date());
  const cert = inv.certificates[0];
  assert.equal(cert.commonName, 'web01.contoso.example');
  assert.equal(cert.keyProtection, 'tpm');
  assert.deepEqual(cert.allocations.map(a => a.host), ['WEB01']);
  assert.throws(() => store.acceptCsr(renewal.id, token, CSR), /already installed/);
});

test('renewal API: create needs a known certificate and a computer name; the target endpoints need the token', async () => {
  const csrDir = await tmp(), inboxDir = await tmp();
  await writeFile(path.join(inboxDir, 'file-HOST.json'), JSON.stringify({ schema: 'c360.envelope/1', collector: 'file', host: 'HOST', collectedAt: new Date().toISOString(),
    certificates: [{ der: ISSUED.raw.toString('base64') }], keys: [] }));
  const server = createApp({ inboxDir, renewals: createRenewalStore(csrDir, { inboxDir }), renewalConfig: () => ({ serverUrl: 'http://192.0.2.31:3360', agentScript: '\\\\fs01\\c360\\Request-C360Renewal.ps1', hostRepo: 'D:\\c360' }) }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body, token) => fetch(`${base}${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { 'X-C360-Token': token } : { 'X-C360-Request': '1' }) }, body: JSON.stringify(body) });
  try {
    const inv = await (await fetch(`${base}/api/inventory`)).json();
    const id = inv.certificates[0].id;
    assert.equal((await post('/api/renewals', { certificateId: 'nope', target: 'web01' })).status, 404);
    assert.equal((await post('/api/renewals', { certificateId: id, target: 'bad name' })).status, 400);
    const created = await (await post('/api/renewals', { certificateId: id, target: 'web01' })).json();
    assert.match(created.token, /^[0-9a-f]{64}$/);
    const list = await (await fetch(`${base}/api/renewals`)).json();
    assert.equal(list.serverUrl, 'http://192.0.2.31:3360');
    assert.equal(list.agentScript, '\\\\fs01\\c360\\Request-C360Renewal.ps1');   // site paths come from config, not code
    assert.equal(list.renewals.length, 1);
    assert.equal(JSON.stringify(list).includes(created.token), false);
    assert.equal((await fetch(`${base}/api/renewals/${created.renewal.id}/request`)).status, 403);
    assert.equal((await post(`/api/renewals/${created.renewal.id}/csr`, { csr: CSR }, 'f'.repeat(64))).status, 403);
    const sent = await (await post(`/api/renewals/${created.renewal.id}/csr`, { csr: CSR }, created.token)).json();
    assert.equal(sent.stage, 'Waiting for issuance');
    assert.equal(sent.submit.length, 2);
    assert.equal(sent.submit[0].cmd, `pwsh -File D:\\c360\\tools\\Submit-C360Renewal.ps1 -Id ${created.renewal.id}`);
    assert.equal(sent.defender.runNow, 'pwsh -File D:\\c360\\tools\\Invoke-C360Defender.ps1 -RunNow -Computer web01');
    assert.equal((await fetch(`${base}/api/renewals/${created.renewal.id}/certificate`, { headers: { 'X-C360-Token': created.token } })).status, 202);
  } finally { server.close(); }
});

test('a cancelled renewal refuses its token', async () => {
  const store = createRenewalStore(await tmp(), { inboxDir: await tmp() });
  const { renewal, token } = store.create(OLD, { target: 'web01' });
  assert.equal(store.cancel(renewal.id).stage, 'Cancelled');
  assert.equal(store.request(renewal.id, token), null);
  assert.throws(() => store.acceptCsr(renewal.id, token, CSR), /wrong token/);
  assert.throws(() => store.cancel('0000000000000000'), /unknown renewal/);
});

test('caChain: finds the issuing CA (verified signature), root last; ignores unrelated CAs', () => {
  const rca = new X509Certificate(readFileSync(fx('rca.pem')));
  const other = new X509Certificate(readFileSync(fx('ca.pem')));
  const chain = caChain(ISSUED, [other.raw.toString('base64'), rca.raw.toString('base64'), 'not-der']);
  assert.equal(chain.length, 1);
  assert.equal(chain[0].root, true);
  assert.match(chain[0].subject, /Renewal Fixture CA/);
  assert.match(chain[0].pem, /BEGIN CERTIFICATE/);
  assert.deepEqual(caChain(ISSUED, [other.raw.toString('base64')]), []);
});
