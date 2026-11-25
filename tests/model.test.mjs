import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, createHash } from 'node:crypto';
import { buildInventory, parseCertificate, validateEnvelope, latestEnvelopes, ENVELOPE_SCHEMA } from '../server/model.mjs';

const fx = n => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const der = pem => new X509Certificate(pem).raw.toString('base64');
const CA = der(fx('ca.pem')), L1 = der(fx('leaf1.pem')), L2 = der(fx('leaf2.pem'));
const K1 = fx('k1.spki.b64').trim();
const K1_SHA = createHash('sha256').update(Buffer.from(K1, 'base64')).digest('hex');
const NOW = new Date();
const env = (collector, extra = {}, collectedAt = NOW.toISOString()) => ({ schema: ENVELOPE_SCHEMA, collector, host: 'TESTPC', collectedAt, certificates: [], keys: [], ...extra });

test('parses DER into the fields the dashboard needs', () => {
  const c = parseCertificate({ der: L1 });
  assert.equal(c.commonName, 'app.example.test');
  assert.equal(c.issuerCommonName, 'Fixture Root CA');
  assert.deepEqual(c.dnsNames, ['app.example.test', 'www.example.test']);
  assert.equal(c.keyAlgorithm, 'EC P-256');
  assert.equal(c.spkiSha256, K1_SHA);
  assert.equal(c.isCA, false);
  assert.equal(parseCertificate({ der: CA }).isCA, true);
});

test('keys and certificates stay separate: one key, two certificates (renewal)', () => {
  const inv = buildInventory([env('luna', {
    keys: [{ label: 'app-key', store: 'luna:my-partition', protection: 'hsm', extractable: false, spki: K1 }],
    certificates: [{ der: L1, location: 'file a' }, { der: L2, location: 'file b' }, { der: CA, location: 'root' }]
  })], NOW);
  assert.equal(inv.keys.length, 1);
  assert.equal(inv.certificates.length, 3);
  assert.deepEqual(inv.keys[0].certificateIds.length, 2);
  assert.equal(inv.summary.keysWithManyCertificates, 1);
  assert.equal(inv.certificates.find(c => c.sha256 && c.der === L1).keyProtection, 'hsm');
  assert.equal(inv.certificates.find(c => c.der === CA).keyId, null);
});

test('a key with no certificate is reported, and keyHint links when SPKI is unknown', () => {
  const inv = buildInventory([env('luna', {
    keys: [{ label: 'lonely', store: 'luna:p', protection: 'hsm' }, { label: 'hinted', store: 'luna:p', protection: 'hsm' }],
    certificates: [{ der: CA, keyHint: 'luna:p|hinted' }]
  })], NOW);
  assert.equal(inv.summary.keysWithoutCertificate, 1);
  const hinted = inv.keys.find(k => k.label === 'hinted');
  assert.equal(hinted.certificateIds.length, 1);
  assert.ok(hinted.spkiSha256, 'key learns its SPKI from the linked certificate');
});

test('the same certificate from two sources merges into one row with both sources', () => {
  const sha1 = new X509Certificate(fx('leaf1.pem')).fingerprint.replace(/:/g, '');
  const inv = buildInventory([
    env('file', { certificates: [{ der: L1, location: 'C:\\x.cer' }] }),
    env('pkilab', { certificates: [{ parsed: { sha1, subject: 'CN=app.example.test', notAfter: '2030-01-01', status: null }, location: 'adcs' }] })
  ], NOW);
  assert.equal(inv.certificates.length, 1);
  assert.deepEqual(inv.certificates[0].sources, ['file', 'pkilab']);
});

test('CT-log rows link to an HSM key through pubkey_sha256 without any DER', () => {
  const inv = buildInventory([
    env('luna', { keys: [{ label: 'le', store: 'luna:p', protection: 'hsm', spkiSha256: K1_SHA }] }),
    env('ct', { certificates: [{ parsed: { sha256: 'ab'.repeat(32), spkiSha256: K1_SHA, dnsNames: ['luna.example.test'], notAfter: '2031-01-01' } }] })
  ], NOW);
  assert.equal(inv.certificates[0].keyId, inv.keys[0].id);
  assert.equal(inv.certificates[0].commonName, 'luna.example.test');
});

test('status: Revoked from any source wins; Expiring within 30 days; Expired after', () => {
  // Days counted from the fixture's own expiry date, so the test does not start failing as the calendar moves on.
  const end = Date.parse(new X509Certificate(Buffer.from(L1, 'base64')).validTo);
  const at = d => new Date(end + d * 86400000);
  const mk = status => [env('a', { certificates: [{ der: L1, status }] })];
  assert.equal(buildInventory(mk('Revoked'), at(-100)).certificates[0].status, 'Revoked');
  assert.equal(buildInventory(mk(null), at(-15)).certificates[0].status, 'Expiring');
  assert.equal(buildInventory(mk(null), at(30)).certificates[0].status, 'Expired');
  assert.equal(buildInventory(mk(null), at(-100)).certificates[0].status, 'Valid');
});

test('newest envelope per collector+host replaces the older snapshot', () => {
  const old = env('file', { certificates: [{ der: L1 }, { der: L2 }] }, '2026-01-01T00:00:00Z');
  const fresh = env('file', { certificates: [{ der: L1 }] }, '2026-02-01T00:00:00Z');
  assert.equal(latestEnvelopes([old, fresh]).length, 1);
  assert.equal(buildInventory([old, fresh], NOW).certificates.length, 1);
});

test('a bad certificate is reported on its collector, not fatal', () => {
  const inv = buildInventory([env('x', { certificates: [{ der: 'bm90IGEgY2VydA==', location: 'junk' }, { der: L1 }] })], NOW);
  assert.equal(inv.certificates.length, 1);
  assert.match(inv.collectors[0].errors[0], /junk/);
});

test('envelope validation', () => {
  assert.deepEqual(validateEnvelope(env('x')), []);
  assert.ok(validateEnvelope({ schema: 'nope' }).length >= 3);
});

test('a keyHint never links a certificate whose public key differs from the key it already knows', () => {
  const inv = buildInventory([
    env('luna', { keys: [{ label: 'le', store: 'luna:p', protection: 'hsm' }] }),
    env('file', { certificates: [{ der: L1, keyHint: 'luna:p|le' }, { der: CA, keyHint: 'luna:p|le' }] })
  ], NOW);
  assert.equal(inv.keys[0].certificateIds.length, 1);
  assert.equal(inv.keys[0].spkiSha256, K1_SHA);
  assert.equal(inv.certificates.find(c => c.der === CA).keyId, null);
});

test('issued vs allocated: provider from the CA source, shared when installed in two places', () => {
  const inv = buildInventory([
    env('adcs', { certificates: [{ der: L1, location: 'ca01 request 5' }] }),
    env('windows', { certificates: [{ der: L1, location: 'PC1:Cert:\\LocalMachine\\My' }, { der: L2, location: 'PC1:Cert:\\LocalMachine\\My' }] }),
    { ...env('windows', { certificates: [{ der: L1, location: 'PC2:Cert:\\LocalMachine\\My' }] }), host: 'PC2' }
  ], NOW);
  const c1 = inv.certificates.find(c => c.der === L1), c2 = inv.certificates.find(c => c.der === L2);
  assert.equal(c1.provider, 'AD CS');
  assert.equal(c1.issued, true);
  assert.equal(c1.allocations.length, 2);
  assert.equal(c1.shared, true);
  assert.equal(c2.issued, false);
  assert.equal(c2.shared, false);
  assert.equal(inv.summary.shared, 1);
});

test("Let's Encrypt staging certificates get their own provider label", async () => {
  const { providerOf } = await import('../server/model.mjs');
  assert.equal(providerOf({ issuer: "CN=(STAGING) Baloney Bulgur YE2, O=(STAGING) Let's Encrypt, C=US", observations: [{ collector: 'file' }] }), "Let's Encrypt (staging)");
  assert.equal(providerOf({ issuer: "CN=YE1, O=Let's Encrypt, C=US", observations: [{ collector: 'file' }] }), "Let's Encrypt");
});

test('Windows/Intune device certificates are marked platform; ordinary ones are not', async () => {
  const { isPlatformCertificate } = await import('../server/model.mjs');
  assert.equal(isPlatformCertificate({ subject: 'CN=0f1e2d3c-aaaa-bbbb-cccc-1234567890ab', issuer: 'CN=MS-Organization-Access, OU=11111111-2222-3333-4444-555555555555' }), true);
  assert.equal(isPlatformCertificate({ subject: 'CN=x', issuer: 'CN=Microsoft Intune MDM Device CA' }), true);
  assert.equal(isPlatformCertificate({ subject: 'CN=6c0e7a1b-1111-2222-3333-444455556666', issuer: 'CN=6c0e7a1b-1111-2222-3333-444455556666' }), true);
  assert.equal(isPlatformCertificate({ subject: 'CN=host.example.test', issuer: "CN=YE1, O=Let's Encrypt, C=US" }), false);
  assert.equal(isPlatformCertificate({ subject: 'CN=6c0e7a1b-1111-2222-3333-444455556666', issuer: 'CN=lab-ca01' }), false);
});

test('expiry bands: expired, 7, 30, 60, 90 days, later', async () => {
  const { expiryBand } = await import('../server/model.mjs');
  assert.deepEqual([-1, 0, 7, 8, 30, 31, 60, 61, 90, 91].map(expiryBand),
    ['Expired', '7 days', '7 days', '30 days', '30 days', '60 days', '60 days', '90 days', '90 days', 'Later']);
});

test('a renewed certificate (same name, same issuer, later dates) is marked replaced and drops out of expiry work', () => {
  // leaf1 and leaf2 are both app.example.test from the fixture root; leaf2 expires later.
  const inv = buildInventory([env('file', { certificates: [{ der: L1, location: 'old.pem' }, { der: L2, location: 'new.pem' }, { der: CA, location: 'root.pem' }] })],
    new Date('2027-05-20T00:00:00Z'));
  const old = inv.certificates.find(c => c.der === L1), cur = inv.certificates.find(c => c.der === L2);
  assert.equal(old.expiryBand, '30 days');
  assert.equal(old.replacedBy, cur.id);
  assert.equal(old.expiryGrade, 'ok');
  assert.equal(cur.replacedBy, null);
  assert.equal(inv.certificates.find(c => c.der === CA).replacedBy, null);
  assert.equal(inv.summary.expiryWork['30 days'] || 0, 0, 'the replaced one is not work');
  assert.equal(inv.summary.expiryWork.Later, 2, 'the current leaf and the root CA');
});

test('expiry grade and renewal: within 7 days is bad, Let\'s Encrypt in the Posh-ACME folder renews by ACME, the rest is manual', () => {
  const soon = new Date('2027-05-25T00:00:00Z');
  const inv = buildInventory([env('file', { certificates: [{ der: L1, location: 'a.pem' }] })], soon);
  const c = inv.certificates[0];
  assert.equal(c.expiryBand, '7 days');
  assert.equal(c.expiryGrade, 'bad');
  assert.equal(c.renewal, 'Manual');
  assert.equal(inv.summary.manualRenewals, 1);
  const le = buildInventory([env('file', { certificates: [{ parsed: { sha256: 'aa'.repeat(32), subject: 'CN=www.example.test',
    issuer: "CN=R11, O=Let's Encrypt, C=US", notAfter: '2027-06-01T00:00:00Z' }, location: 'posh-acme' }] })], soon);
  assert.equal(le.certificates[0].renewal, 'ACME (Posh-ACME)');
  assert.equal(le.summary.manualRenewals, 0);
});

test('a revoked certificate is never expiry work', () => {
  const inv = buildInventory([env('adcs', { certificates: [{ der: L1, status: 'Revoked' }] })], new Date('2027-05-25T00:00:00Z'));
  assert.equal(inv.certificates[0].expiryGrade, 'ok');
  assert.deepEqual(inv.summary.expiryWork, {});
});

test('TLS sweep: the server it reached is where the certificate is installed, and two servers make it shared', () => {
  const inv = buildInventory([env('tlsscan', { certificates: [{ der: L1, location: 'tls://192.0.2.10:443', target: '192.0.2.10:443' },
    { der: L1, location: 'tls://192.0.2.11:443', target: '192.0.2.11:443' }] })], NOW);
  const c = inv.certificates[0];
  assert.deepEqual(c.allocations.map(a => a.host).sort(), ['192.0.2.10', '192.0.2.11']);
  assert.equal(c.shared, true);
  assert.equal(inv.summary.tlsEndpoints, 2);
});

test('shadow: a live CT-only certificate with no known key or install is flagged; an unexpected issuer is flagged; held ones are not', () => {
  const ct = (cn, issuer, extra = {}) => ({ parsed: { sha256: Buffer.from(cn).toString('hex').padEnd(64, '0').slice(0, 64), subject: `CN=${cn}`, issuer,
    dnsNames: [cn], notBefore: NOW.toISOString(), notAfter: new Date(NOW.getTime() + 60 * 86400000).toISOString(), ...extra } });
  const inv = buildInventory([
    env('ct', { certificates: [ct('rogue.example.test', 'CN=Other CA, O=Other'), ct('held.example.test', "CN=R11, O=Let's Encrypt"), ct('le-orphan.example.test', "CN=E6, O=Let's Encrypt")] }),
    env('file', { certificates: [ct('held.example.test', "CN=R11, O=Let's Encrypt")] })
  ], NOW, { expectedIssuers: ["Let's Encrypt"] });
  const by = n => inv.certificates.find(c => c.commonName === n);
  assert.equal(by('rogue.example.test').shadow.length, 2);
  assert.equal(by('le-orphan.example.test').shadow.length, 1);
  assert.deepEqual(by('held.example.test').shadow, []);
  assert.equal(inv.summary.shadow, 2);
  assert.ok(by('rogue.example.test').posture.findings.some(f => f.check === 'Shadow'));
});
