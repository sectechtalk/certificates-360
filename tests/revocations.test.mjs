process.env.C360_AUTH ??= 'none';   // these tests cover the pages, not sign-in (tests/auth.test.mjs does)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { buildInventory, ENVELOPE_SCHEMA, cleanRequest, parseCertificate } from '../server/model.mjs';
import { matchRevocations, normalizeSerial, proofFromTest } from '../server/revocations.mjs';
import { createApp } from '../server/index.mjs';

const fx = n => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const L1 = new X509Certificate(fx('leaf1.pem')).raw.toString('base64');
const L1_SERIAL = parseCertificate({ der: L1 }).serial;
const NOW = new Date();
const env = (collector, extra = {}) => ({ schema: ENVELOPE_SCHEMA, collector, host: 'TESTPC', collectedAt: NOW.toISOString(), certificates: [], keys: [], ...extra });
const SYS = 'a'.repeat(32), SYS2 = 'b'.repeat(32), SYS3 = 'c'.repeat(32);
const req = (sysId, serialNumber, extra = {}) => ({ sysId, number: 'RITM0010001', serialNumber, ca: 'Fixture Root CA', reasonCode: 'Key compromise', ...extra });
const parsedCert = (serial, status) => ({ parsed: { sha256: serial.padEnd(64, '0'), subject: 'CN=old.example.test', issuer: 'CN=Fixture CA', notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z', serial }, status });

test('normalizeSerial ignores case, separators and leading zeros', () => {
  assert.equal(normalizeSerial('00:AB:cd 01'), 'abcd01');
  assert.equal(normalizeSerial('0000'), '0');
  assert.equal(normalizeSerial(''), '');
});

test('cleanRequest keeps known fields, drops bad ids and foreign links', () => {
  assert.equal(cleanRequest({ sysId: 'nope' }), null);
  const r = cleanRequest({ sysId: SYS, number: 'RITM1\u0007', link: 'https://evil.example/x', extra: 'x', justification: 'y'.repeat(5000) });
  assert.equal(r.number, 'RITM1');
  assert.equal(r.link, null);
  assert.equal(r.extra, undefined);
  assert.equal(r.justification.length, 2000);
  assert.equal(cleanRequest({ sysId: SYS, link: `https://dev1.service-now.com/sc_req_item.do?sys_id=${SYS}` }).link, `https://dev1.service-now.com/sc_req_item.do?sys_id=${SYS}`);
});

test('requests flow from the servicenow envelope and are matched to stages', () => {
  const inv = buildInventory([
    env('servicenow', { requests: [req(SYS, L1_SERIAL.match(/../g).join(':').toUpperCase()), req(SYS2, 'ab12'), req(SYS3, 'ffff')] }),
    env('windows', { certificates: [{ der: L1, location: 'Cert:\\LocalMachine\\My' }] }),
    env('adcs', { certificates: [parsedCert('00ab12', 'Revoked')] })
  ], NOW);
  assert.equal(inv.requests.length, 3);
  assert.equal(inv.collectors.find(c => c.collector === 'servicenow').requests, 3);
  const [waiting, proven, missing] = matchRevocations(inv.requests, inv);
  assert.equal(waiting.stage, 'Waiting for revocation');
  assert.deepEqual(waiting.blastRadius.computers, ['TESTPC']);
  assert.match(waiting.evidence, /Installed on: TESTPC/);
  assert.equal(proven.stage, 'Proven', 'no DER: the CA record is the proof');
  assert.match(proven.proofBasis, /no DER/);
  assert.equal(missing.stage, 'Not in inventory');
  assert.equal(missing.evidence, null);
});

test('a revoked certificate held in full needs CRL or OCSP proof', () => {
  const inv = buildInventory([env('servicenow', { requests: [req(SYS, L1_SERIAL)] }), env('adcs', { certificates: [{ der: L1, status: 'Revoked' }] })], NOW);
  assert.equal(matchRevocations(inv.requests, inv)[0].stage, 'Revoked at CA');
  const proofs = { [SYS]: { ranAt: NOW.toISOString(), crlListed: true, ocspRevoked: false, ocspStatus: null } };
  const r = matchRevocations(inv.requests, inv, proofs)[0];
  assert.equal(r.stage, 'Proven');
  assert.match(r.evidence, /CRL: serial listed/);
});

test('proofFromTest reads CRL and OCSP results from a certificate test', () => {
  const p = proofFromTest({ ranAt: 'x', checks: [{ name: 'CRL', group: [{ detail: 'serial 01 found: THIS CERTIFICATE IS REVOKED' }] }, { name: 'OCSP', detail: 'responder said status REVOKED' }] });
  assert.equal(p.crlListed, true);
  assert.equal(p.ocspRevoked, true);
  assert.equal(p.ocspStatus, 'revoked');
  const q = proofFromTest({ ranAt: 'x', checks: [{ detail: 'status GOOD' }] });
  assert.deepEqual([q.crlListed, q.ocspRevoked, q.ocspStatus], [false, false, 'good']);
});

test('inventory API carries revocations and stage counts; prove refuses unknown ids', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'c360-rev-'));
  await writeFile(path.join(dir, 'servicenow-TESTPC.json'), JSON.stringify(env('servicenow', { requests: [req(SYS, 'ffff')] })));
  const server = createApp({ inboxDir: dir, proofsDir: dir }).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${base}/api/inventory`)).json();
    assert.equal(inv.revocations.length, 1);
    assert.equal(inv.summary.revocations['Not in inventory'], 1);
    assert.equal((await fetch(`${base}/api/revocations/nothex/prove`, { method: 'POST', headers: { 'X-C360-Request': '1' } })).status, 400);
    assert.equal((await fetch(`${base}/api/revocations/${SYS2}/prove`, { method: 'POST', headers: { 'X-C360-Request': '1' } })).status, 404);
    assert.equal((await fetch(`${base}/api/revocations/${SYS}/prove`, { method: 'POST', headers: { 'X-C360-Request': '1' } })).status, 422);
  } finally { server.close(); }
});
