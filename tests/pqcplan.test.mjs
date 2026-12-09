// Hardening > Why not convert a CA to PQC: the reasons, options and plan (pqcplan.js), the live CA verdict, and the wiring.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const mod = { exports: {} };
vm.runInNewContext(read('public/pqcplan.js'), { module: mod, globalThis: {} });
const P = mod.exports;

test('every reason says why, what it means and links its source; the plan and options are complete', () => {
  assert.ok(P.SUMMARY.length > 200);
  assert.ok(P.REASONS.length >= 5);
  for (const r of P.REASONS) {
    assert.ok(r.id && r.title && r.why && r.result, r.id);
    assert.match(r.source, /^https:\/\//, r.id);
  }
  for (const id of ['no-migration', 'os', 'chain', 'clients', 'uses']) assert.ok(P.REASONS.some(r => r.id === id), `missing reason ${id}`);
  assert.equal(P.OPTIONS.filter(o => o.verdict === 'Recommended').length, 1);
  assert.ok(P.PLAN.length >= 5);
  for (const s of P.SOURCES) assert.match(s.url, /^https:\/\//);
});

test('a CA is post-quantum only with an ML-DSA (or SLH-DSA) key or signature', () => {
  assert.equal(P.verdict({ keyAlgorithm: 'RSA', keySize: 4096, signatureAlgorithm: 'sha256RSA' }), 'classical');
  assert.equal(P.verdict({ keyAlgorithm: 'ECDSA_P384', signatureAlgorithm: 'sha384ECDSA' }), 'classical');
  assert.equal(P.verdict({ keyAlgorithm: 'ML-DSA-87', signatureAlgorithm: '' }), 'pqc');
  assert.equal(P.verdict({ keyAlgorithm: 'ML-DSA:87' }), 'pqc');
  assert.equal(P.verdict({ keyAlgorithm: '2.16.840.1.101.3.4.3.19' }), 'pqc');
  assert.equal(P.verdict({ keyAlgorithm: 'Unknown', signatureAlgorithm: '2.16.840.1.101.3.4.3.18' }), 'pqc');
  assert.equal(P.verdict({}), 'unknown');
});

test('the page is under Hardening after PQC readiness, loads before app.js and has a renderer', () => {
  const html = read('public/index.html'), app = read('public/app.js');
  assert.match(html, /<a class="nav-item" href="#pqcplan" data-tab="pqcplan"><span data-nav-icon="book-open"><\/span>Why not convert a CA to PQC<\/a>/);
  assert.ok(html.indexOf('data-tab="pqcplan"') > html.indexOf('data-tab="pqc"'));
  assert.ok(html.indexOf('data-tab="pqcplan"') < html.indexOf('data-section="detect"'));
  assert.ok(html.indexOf('src="pqcplan.js"') > 0 && html.indexOf('src="pqcplan.js"') < html.indexOf('src="app.js"'));
  assert.match(app, /pqcplan: renderPqcPlan/);
  assert.match(read('package.json'), /node --check public\/pqcplan\.js/);
});

test('the page text carries no site details (it ships in the public repo)', () => {
  const deny = JSON.parse(read('tools/public-export.json')).denyTerms;
  const body = read('public/pqcplan.js').toLowerCase();
  for (const term of deny) assert.ok(!body.includes(term.toLowerCase()), `pqcplan.js contains "${term}"`);
  assert.doesNotMatch(body, /\bsec(pq)?ca\d|\bsec(pq)?root\d/);
});
