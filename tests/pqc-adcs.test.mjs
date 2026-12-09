// Post-quantum AD CS checks (server/pqc-adcs.mjs) and the stricter 256-bit grading on the PQC page (server/pqc.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pqcCaChecks, mlDsaLevel } from '../server/pqc-adcs.mjs';
import { templateCrypto } from '../server/adcs.mjs';
import { gradeEndpoint, DEADLINES } from '../server/pqc.mjs';

const pqcHealth = (over = {}) => ({ ca: 'Contoso PQC Issuing CA', caType: 1, keyProvider: 'Microsoft Software Key Storage Provider', keyAlgorithm: 'ML-DSA', hashAlgorithm: 'NoHash',
  osName: 'Windows Server 2025 Datacenter', osBuild: 26100, osUbr: 33828, caCerts: [], ...over });
const hierarchy = [
  { thumbprint: 'R', name: 'Contoso PQC Root', role: 'root', offline: true, keyAlgorithm: 'ML-DSA-87', parent: null },
  { thumbprint: 'I', name: 'Contoso PQC Issuing CA', role: 'issuing', current: true, keyAlgorithm: 'ML-DSA-87', parent: 'R' }
];
const tpl = (name, over = {}) => ({ name, displayName: name, schemaVersion: 4, keySpec: 2, keyUsage: 0x80, ekus: ['1.3.6.1.5.5.7.3.1'], appPolicies: [], keyAlgorithm: 'ML-DSA:87', hashAlgorithm: 'NoHash', ...over });
const run = (templates, published, health = pqcHealth(), h = hierarchy) => pqcCaChecks({ health, hierarchy: h, templates, localCa: { name: health.ca, published }, forest: 'contoso.example' });
const st = (checks, check) => checks.filter(c => c.check === check).map(c => c.status);

test('templateCrypto reads the CNG algorithm and hash from msPKI-RA-Application-Policies', () => {
  assert.deepEqual(templateCrypto('msPKI-Asymmetric-Algorithm`PZPWSTR`ML-DSA:87`msPKI-Hash-Algorithm`PZPWSTR`NoHash`msPKI-Key-Usage`DWORD`16777215`'), { keyAlgorithm: 'ML-DSA:87', hashAlgorithm: 'NoHash' });
  assert.deepEqual(templateCrypto(null), { keyAlgorithm: null, hashAlgorithm: null });
  assert.equal(mlDsaLevel('ML-DSA:65'), 65);
  assert.equal(mlDsaLevel('ML-DSA-87'), 87);
  assert.equal(mlDsaLevel('RSA'), null);
});

test('a correctly built ML-DSA-87 CA with clean templates passes every check', () => {
  const checks = run([tpl('PQCWebServer'), tpl('PQCCodeSigning', { ekus: ['1.3.6.1.5.5.7.3.3'] })], ['PQCWebServer', 'PQCCodeSigning']);
  assert.ok(checks.length >= 7);
  assert.deepEqual([...new Set(checks.map(c => c.status))], ['pass'], JSON.stringify(checks.filter(c => c.status !== 'pass')));
});

test('old Windows build, ML-DSA-65 key, a hash and an enterprise root are flagged', () => {
  const checks = run([], [], pqcHealth({ osUbr: 1742, hashAlgorithm: 'SHA256', caType: 0 }), [{ ...hierarchy[1], keyAlgorithm: 'ML-DSA-65', parent: null }]);
  assert.deepEqual(st(checks, 'pqc-os'), ['fail']);
  assert.deepEqual(st(checks, 'pqc-alg'), ['warn']);
  assert.deepEqual(st(checks, 'pqc-hash'), ['warn']);
  assert.deepEqual(st(checks, 'pqc-ca-type'), ['warn']);
});

test('a PQC CA under a classical root fails', () => {
  const checks = run([], [], pqcHealth(), [{ ...hierarchy[0], keyAlgorithm: 'RSA', keySize: 4096 }, hierarchy[1]]);
  assert.deepEqual(st(checks, 'pqc-root'), ['fail']);
});

test('template rules: encryption purpose, key encipherment, EFS / Secure Email, old version fail; ML-DSA-65 warns; classical template on the PQC CA fails', () => {
  const checks = run([
    tpl('Enc', { keySpec: 1 }), tpl('KeyEnc', { keyUsage: 0xa0 }), tpl('Efs', { appPolicies: ['1.3.6.1.4.1.311.10.3.4'] }), tpl('Mail', { ekus: ['1.3.6.1.5.5.7.3.4'] }),
    tpl('V2', { schemaVersion: 2 }), tpl('Lvl65', { keyAlgorithm: 'ML-DSA:65' }), tpl('RsaWeb', { keyAlgorithm: 'RSA', hashAlgorithm: 'SHA384' })
  ], ['Enc', 'KeyEnc', 'Efs', 'Mail', 'V2', 'Lvl65', 'RsaWeb']);
  const byObj = Object.fromEntries(checks.filter(c => c.check === 'pqc-template').map(c => [c.ca.split(' ').pop(), c.status]));
  assert.deepEqual(byObj, { Enc: 'fail', KeyEnc: 'fail', Efs: 'fail', Mail: 'fail', V2: 'fail', Lvl65: 'warn' });
  assert.deepEqual(st(checks, 'pqc-published-only'), ['fail']);
});

test('a classical CA publishing an ML-DSA template is flagged; otherwise a classical CA gets no PQC checks', () => {
  const classical = { ca: 'Contoso Issuing CA 1', caType: 1, keyProvider: 'Microsoft Software Key Storage Provider', keyAlgorithm: 'RSA', hashAlgorithm: 'SHA384', caCerts: [] };
  assert.deepEqual(st(run([tpl('PQCWebServer')], ['PQCWebServer'], classical, []), 'pqc-template-on-classical'), ['fail']);
  assert.equal(run([tpl('RsaWeb', { keyAlgorithm: 'RSA' })], ['RsaWeb'], classical, []).length, 0);
});

test('PQC page: deadlines listed, 256-bit curves and server keys graded Warn, ML-KEM hybrids unaffected', () => {
  assert.deepEqual(DEADLINES.map(d => d.date), ['2030-12-31', '2031-12-31']);
  const base = { reachable: true, versions: { 'TLS 1.3': true }, suites13: ['TLS_AES_256_GCM_SHA384'], suites12: [] };
  const p256 = gradeEndpoint({ ...base, groups: ['SecP384r1MLKEM1024', 'x25519'], certificate: { keyAlgorithm: 'EC P-256' } });
  assert.equal(p256.grade, 'warn');
  assert.ok(p256.findings.some(f => f.sev === 'warn' && /x25519/.test(f.text)));
  assert.ok(p256.findings.some(f => f.sev === 'warn' && /EC P-256/.test(f.text)));
  const clean = gradeEndpoint({ ...base, groups: ['SecP384r1MLKEM1024', 'X25519MLKEM768', 'secp384r1'], certificate: { keyAlgorithm: 'EC P-384' } });
  assert.equal(clean.grade, 'ok', JSON.stringify(clean.findings));   // the X25519MLKEM768 hybrid is not graded down
  assert.equal(clean.level, 'CNSA 2.0 ready');
});
