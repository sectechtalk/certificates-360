import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { buildInventory, ENVELOPE_SCHEMA } from '../server/model.mjs';
import { publicMaxDays, postureFindings, postureGrade } from '../server/posture.mjs';
import { signatureHashOf } from '../server/pkix.mjs';

const fx = n => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const der = pem => new X509Certificate(pem).raw.toString('base64');
const L1 = der(fx('leaf1.pem'));
const env = (collector, extra = {}, host = 'TESTPC') => ({ schema: ENVELOPE_SCHEMA, collector, host, collectedAt: new Date().toISOString(), certificates: [], keys: [], ...extra });
const parsed = (cn, issuer, notBefore, notAfter, extra = {}) => ({ parsed: { sha256: Buffer.from(cn + notAfter).toString('hex').padEnd(64, '0').slice(0, 64), subject: `CN=${cn}`, issuer, notBefore, notAfter, keyAlgorithm: 'RSA 2048', ...extra } });

test('public lifetime steps (SC-081): 398, then 200, 100 and 47 days', () => {
  assert.equal(publicMaxDays('2026-03-14T00:00:00Z'), 398);
  assert.equal(publicMaxDays('2026-03-15T00:00:00Z'), 200);
  assert.equal(publicMaxDays('2027-06-01T00:00:00Z'), 100);
  assert.equal(publicMaxDays('2029-03-15T00:00:00Z'), 47);
});

test('signature hash is read from the certificate', () => {
  assert.equal(signatureHashOf(Buffer.from(L1, 'base64')), 'sha256');
});

test('expired and installed nowhere is history (not work, not graded); expired and installed is an outage', () => {
  const now = new Date('2027-07-01T00:00:00Z');   // leaf1 expired 2027-05-28
  const nowhere = buildInventory([env('adcs', { certificates: [{ der: L1 }] })], now);
  assert.equal(nowhere.certificates[0].expiredHistory, true);
  assert.deepEqual(nowhere.summary.expiryWork, {});
  assert.equal(nowhere.summary.expiredHistory, 1);
  assert.equal(nowhere.certificates[0].posture, null);
  const installed = buildInventory([env('windows', { certificates: [{ der: L1, location: 'LocalMachine\\My' }] })], now);
  assert.equal(installed.certificates[0].expiredHistory, false);
  assert.equal(installed.summary.expiryWork.Expired, 1);
  assert.equal(installed.certificates[0].posture.grade, 'bad');
});

test("a public certificate renewed by hand is flagged for 47-day readiness; Let's Encrypt via Posh-ACME is not", () => {
  const now = new Date('2026-11-13T00:00:00Z');
  const inv = buildInventory([
    env('ct', { certificates: [parsed('shop.example.test', 'CN=Some Public CA, O=Public', '2026-10-01T00:00:00Z', '2027-04-01T00:00:00Z')] }),
    env('file', { certificates: [parsed('www.example.test', "CN=R11, O=Let's Encrypt, C=US", '2026-10-01T00:00:00Z', '2026-12-30T00:00:00Z')] })
  ], now);
  const shop = inv.certificates.find(c => c.commonName === 'shop.example.test');
  const www = inv.certificates.find(c => c.commonName === 'www.example.test');
  assert.ok(shop.posture.findings.some(f => f.check === '47-day readiness'));
  assert.equal(shop.posture.grade, 'warn');
  assert.equal(www.renewal, 'ACME (Posh-ACME)');
  assert.ok(!www.posture.findings.some(f => f.check === '47-day readiness'));
  assert.equal(inv.summary.posture.publicCount, 2);
  assert.equal(inv.summary.posture.publicAutomatedPct, 50);
  assert.equal(inv.summary.posture.quantumVulnerable, 2);
});

test('a public certificate longer than the limit in force at issuance is bad', () => {
  const inv = buildInventory([env('ct', { certificates: [parsed('long.example.test', 'CN=Public CA', '2026-06-01T00:00:00Z', '2027-06-01T00:00:00Z')] })], new Date('2026-11-13T00:00:00Z'));
  const f = inv.certificates[0].posture.findings.find(x => x.check === 'Lifetime');
  assert.equal(f.sev, 'bad');
});

test('findings: small RSA, SHA-1, software key, exportable key, shared; worst grade wins', () => {
  const cert = { keyAlgorithm: 'RSA 1024', signatureHash: 'sha1', selfSigned: false, keyProtection: 'software', shared: true,
    allocations: [{}, {}], expiryGrade: 'ok', notBefore: '2026-01-01T00:00:00Z', notAfter: '2026-12-01T00:00:00Z', sources: ['adcs'], renewal: 'Manual' };
  const f = postureFindings(cert, { extractable: true });
  assert.deepEqual(f.map(x => x.check), ['Key size', 'Signature', 'Key protection', 'Key protection', 'Shared']);
  assert.equal(postureGrade(f), 'bad');
  assert.equal(postureGrade([]), 'ok');
});
