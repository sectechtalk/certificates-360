// PQC readiness > safe TLS cipher suites and key exchange groups (public/ciphers.js): every value has points in every
// source, the score is the average, the sources are cited, and the providers table filters by single values.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const mod = { exports: {} };
vm.runInNewContext(read('public/ciphers.js'), { module: mod, globalThis: {} });
const C = mod.exports;
const RATED = ['iana', 'mozilla', 'nist', 'bsi', 'cnsa'];

test('at least three cited sources, each with a link', () => {
  assert.ok(C.SOURCES.length >= 3);
  for (const s of C.SOURCES) { assert.match(s.url, /^https:\/\//, s.key); assert.ok(s.label && s.what, s.key); }
  for (const k of [...RATED, 'ssllabs']) assert.ok(C.SOURCES.some(s => s.key === k), k);
});

test('every suite and group has a verdict with points from every source, and a 0-100 score', () => {
  for (const x of [...C.SUITES, ...C.GROUPS]) {
    for (const k of RATED) assert.equal(typeof C.POINTS[k][String(x[k])], 'number', `${x.name}: ${k} = ${x[k]}`);
    const n = C.score(x);
    assert.ok(n >= 0 && n <= 100, x.name);
  }
  for (const x of C.SUITES) assert.equal(typeof C.POINTS.ssllabs[x.bits], 'number', x.name);
  assert.equal(new Set(C.SUITES.map(x => x.name)).size, C.SUITES.length, 'no duplicate suites');
  assert.equal(new Set(C.GROUPS.map(x => x.name)).size, C.GROUPS.length, 'no duplicate groups');
});

test('the score is the average of the source points; known anchors', () => {
  const s = n => C.SUITES.find(x => x.name === n);
  assert.equal(C.score(s('TLS_AES_256_GCM_SHA384')), 100);
  assert.equal(C.score(s('TLS_AES_128_GCM_SHA256')), Math.round((100 + 100 + 100 + 100 + 25 + 80) / 6));
  assert.ok(C.score(s('TLS_AES_256_GCM_SHA384')) > C.score(s('TLS_DHE_RSA_WITH_AES_128_GCM_SHA256')));
  assert.equal(C.band(100), 'Best'); assert.equal(C.band(70), 'Good'); assert.equal(C.band(50), 'Acceptable'); assert.equal(C.band(49), 'Only if needed');
  const g = n => C.GROUPS.find(x => x.name === n);
  assert.equal(g('X25519MLKEM768').quantumSafe, true);
  assert.equal(g('secp384r1').quantumSafe, false);
});

test('nothing broken is listed: no SHA-1, 3DES, RC4, export, NULL or RSA key transport suites', () => {
  for (const x of C.SUITES) assert.doesNotMatch(x.name, /_SHA$|3DES|RC4|EXPORT|NULL|^TLS_RSA_WITH|_anon_/, x.name);
});

test('PQC page: ciphers.js loads before app.js; providers columns filter by single values; cipher tables render', () => {
  const html = read('public/index.html'), app = read('public/app.js');
  assert.ok(html.indexOf('src="ciphers.js"') > 0 && html.indexOf('src="ciphers.js"') < html.indexOf('src="app.js"'));
  assert.match(read('package.json'), /node --check public\/ciphers\.js/);
  assert.match(app, /grid\('pqc-ciphers'/);
  assert.match(app, /grid\('pqc-groups'/);
  assert.match(app, /\.\.\.pqcCipherTables\(\)/);
  assert.match(app, /\{ key: 'classical', label: 'Classical key types', values: p => p\.classical,/);
  assert.match(app, /\{ key: 'pqc', label: 'Post-quantum it can issue', values: p => \(p\.pqc\.length \? p\.pqc : \['none yet'\]\)/);
});

test('the cipher data carries no site details (it ships in the public repo)', () => {
  const deny = JSON.parse(read('tools/public-export.json')).denyTerms;
  const body = read('public/ciphers.js').toLowerCase();
  for (const term of deny) assert.ok(!body.includes(term.toLowerCase()), `ciphers.js contains "${term}"`);
});
