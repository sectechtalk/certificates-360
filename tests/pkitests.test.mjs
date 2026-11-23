process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, writeFile, readdir, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { certInfo, parseCrl, parseOcspResponse, ocspRequest, ariCertId } from '../server/pkix.mjs';
import { testCertificate, testIssuer } from '../server/tests.mjs';
import { buildInventory } from '../server/model.mjs';
import { createApp } from '../server/index.mjs';
import { createHostQueue } from '../server/hostqueue.mjs';

const fx = n => readFileSync(new URL(`./fixtures/pki/${n}`, import.meta.url));
const NOW = new Date('2026-11-11T00:00:00Z');   // inside the fixture CRL's 7-day window
const root = certInfo(fx('root.pem')), good = certInfo(fx('good.pem')), revoked = certInfo(fx('revoked.pem'));

// Fake network: the fixture PKI's URLs. OCSP answers by the serial in the request.
function fakeFetch(extra = {}) {
  return async (url, init = {}) => {
    let body = extra[url];
    if (url === 'http://pki.example.test/root.crl') body = fx('root.crl');
    if (url === 'http://pki.example.test/root.crt') body = fx('root.der');
    if (url === 'http://ocsp.example.test') body = Buffer.from(init.body).includes(revoked.serialBytes) ? fx('ocsp-revoked.der') : fx('ocsp-good.der');
    if (body === undefined) { const e = new TypeError('fetch failed'); e.cause = { code: 'ENOTFOUND' }; throw e; }
    if (typeof body === 'object' && !Buffer.isBuffer(body)) return new Response(JSON.stringify(body.json), { status: body.status || 200 });
    return new Response(body, { status: 200 });
  };
}

test('certificate extensions: CDP, AIA, OCSP, AKI', () => {
  assert.deepEqual(good.cdp, ['http://pki.example.test/root.crl']);
  assert.deepEqual(good.caIssuers, ['http://pki.example.test/root.crt']);
  assert.deepEqual(good.ocsp, ['http://ocsp.example.test']);
  assert.equal(good.aki.toString('hex'), root.ski.toString('hex'));
  assert.equal(ariCertId(good), `${good.aki.toString('base64url')}.${good.serialBytes.toString('base64url')}`);
});

test('CRL: dates, revoked serial, signature checked against the issuer', () => {
  const crl = parseCrl(fx('root.crl'), root.x.publicKey);
  assert.equal(crl.revoked.length, 1);
  assert.equal(crl.revoked[0].serial, revoked.serial.replace(/^0+/, ''));
  assert.equal(crl.signatureOk, true);
  assert.equal(parseCrl(fx('root.crl'), good.x.publicKey).signatureOk, false);
  assert.ok(Date.parse(crl.nextUpdate) > Date.parse(crl.thisUpdate));
});

test('OCSP: request encodes, responses read as good / revoked and signed by the CA', () => {
  assert.equal(ocspRequest(good, root)[0], 0x30);
  assert.equal(parseOcspResponse(fx('ocsp-good.der'), root.x.publicKey).certStatus, 'good');
  const r = parseOcspResponse(fx('ocsp-revoked.der'), root.x.publicKey);
  assert.equal(r.certStatus, 'revoked');
  assert.equal(r.signedByIssuer, true);
});

test('certificate test: a good certificate passes, a revoked one fails on CRL and OCSP', async () => {
  const ok = await testCertificate(fx('good.pem'), 'full', { fetchImpl: fakeFetch(), now: NOW, name: 'good' });
  assert.deepEqual(ok.checks.filter(c => c.status === 'fail'), []);
  assert.ok(ok.checks.some(c => c.name.startsWith('CRL') && c.status === 'pass'));
  assert.ok(ok.checks.some(c => c.name.startsWith('OCSP') && /GOOD/.test(c.detail)));
  assert.ok(ok.checks.some(c => c.name === 'Chain' && c.status === 'pass'));
  assert.ok(ok.commands.some(c => c.cmd.includes('certutil -verify -urlfetch')));
  assert.ok(ok.commands.some(c => c.cmd.includes(root.x.fingerprint.replace(/:/g, ''))), 'trust store command lists the root thumbprint');
  const bad = await testCertificate(fx('revoked.pem'), 'full', { fetchImpl: fakeFetch(), now: NOW });
  assert.ok(bad.checks.some(c => c.name.startsWith('CRL') && c.status === 'fail' && /REVOKED/.test(c.detail)));
  assert.ok(bad.checks.some(c => c.name.startsWith('OCSP') && c.status === 'fail'));
});

test('certificate test: unreachable URLs fail with a reason instead of throwing', async () => {
  const r = await testCertificate(fx('good.pem'), 'crl', { fetchImpl: async () => { const e = new TypeError('fetch failed'); e.cause = { code: 'ENOTFOUND' }; throw e; }, now: NOW });
  const crl = r.checks.find(c => c.name.startsWith('CRL'));
  assert.equal(crl.status, 'fail');
  assert.match(crl.detail, /does not resolve/);
});

test('issuer tests: OpenBao health, CA and CRL; Let\'s Encrypt directories', async () => {
  const inv = buildInventory([], NOW);
  const bao = await testIssuer('openbao', inv, { openbao: { url: 'http://bao.test:8200', mount: 'pki' } }, { now: NOW, fetchImpl: fakeFetch({
    'http://bao.test:8200/v1/sys/health': { json: { initialized: true, sealed: false, version: '2.3.1' } },
    'http://bao.test:8200/v1/pki/ca': fx('root.der'), 'http://bao.test:8200/v1/pki/crl': fx('root.crl') }) });
  assert.equal(bao.checks.find(c => c.name.startsWith('Health')).status, 'pass');
  assert.match(bao.checks.find(c => c.name.startsWith('CRL')).detail, /signature verified/);
  const le = await testIssuer('letsencrypt', inv, {}, { now: NOW, fetchImpl: fakeFetch({
    'https://acme-v02.api.letsencrypt.org/directory': { json: { newOrder: 'x', renewalInfo: 'https://ari.test/' } },
    'https://acme-staging-v02.api.letsencrypt.org/directory': { json: { newOrder: 'x' } } }) });
  assert.equal(le.checks.filter(c => c.name.startsWith('ACME')).every(c => c.status === 'pass'), true);
  await assert.rejects(testIssuer('nope', inv, {}), /unknown issuer/);
});

test('API: certificate test with the Windows script queues a request for the host runner', async () => {
  const inbox = await mkdtemp(path.join(os.tmpdir(), 'c360-in-')), tests = await mkdtemp(path.join(os.tmpdir(), 'c360-t-'));
  const der = good.der.toString('base64');
  await writeFile(path.join(inbox, 'file-T.json'), JSON.stringify({ schema: 'c360.envelope/1', collector: 'file', host: 'T', collectedAt: NOW.toISOString(), certificates: [{ der }, { der: root.der.toString('base64') }] }));
  const hostQueue = createHostQueue(tests);
  const server = createApp({ inboxDir: inbox, now: () => NOW, fetchImpl: fakeFetch(), hostQueue, tests: () => ({}) }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${base}/api/inventory`)).json();
    const id = inv.certificates.find(c => c.commonName === 'good.example.test').id;
    const r = await (await fetch(`${base}/api/tests/certificate/${encodeURIComponent(id)}`, { method: 'POST', headers: { 'content-type': 'application/json', 'X-C360-Request': '1' }, body: '{"script":"windows"}' })).json();
    assert.equal(r.host.state, 'queued');
    const files = await readdir(path.join(tests, 'requests'));
    assert.deepEqual(files, [`${r.host.id}.json`]);
    assert.equal((await (await fetch(`${base}/api/tests/host/${r.host.id}`)).json()).state, 'queued');
    await mkdir(path.join(tests, 'results'), { recursive: true });
    await writeFile(path.join(tests, 'results', `${r.host.id}.json`), '﻿' + JSON.stringify({ id: r.host.id, ranOn: 'HOST01', checks: [] }));
    assert.equal((await (await fetch(`${base}/api/tests/host/${r.host.id}`)).json()).ranOn, 'HOST01');
    assert.equal((await fetch(`${base}/api/tests/host/..%2F..%2Fetc`)).status, 404);
    assert.equal((await fetch(`${base}/api/tests/issuer/nope`, { method: 'POST', headers: { 'X-C360-Request': '1' } })).status, 404);
  } finally { server.close(); }
});
