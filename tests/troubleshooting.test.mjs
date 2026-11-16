// Tests > Troubleshooting: ten steps, and a known next step for every check a test can report.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const mod = { exports: {} };
vm.runInNewContext(read('public/troubleshooting.js'), { module: mod, globalThis: {} });
const T = mod.exports;
const handled = [...T.STEPS.flatMap(s => s.checks), ...T.ISSUERS.flatMap(s => s.checks)].map(c => c.check);

// Static start of every check name: check('Name', ...) / check(`Name ${x}`, ...) in tests.mjs, Check 'Name' in the host runner.
function checkNames() {
  const js = [...read('server/tests.mjs').matchAll(/check\(\s*(['`])((?:\\.|(?!\1).)*)\1/g)].map(m => m[2].replace(/\\'/g, "'"));
  const ps = [...read('tools/Invoke-C360HostTests.ps1').matchAll(/Check (["'])((?:(?!\1).)*)\1/g)].map(m => m[2]);
  return [...js, ...ps].map(n => n.split(/\$\{|\$\(|\$[a-z]/i)[0].replace(/[:\s]+$/, '')).filter(Boolean);
}

test('troubleshooting has exactly ten steps, each with a title, a reason and automation or a stated gap', () => {
  assert.equal(T.STEPS.length, 10);
  for (const s of T.STEPS) {
    assert.ok(s.id && s.title && s.why, s.id);
    assert.ok(s.checks.length || s.gap || s.fix,`${s.id} names its checks or says what is not automated`);
    for (const r of s.run || []) assert.ok(['certtest', 'issuertest', 'expiry', 'discovery', 'allocations', 'hsm', 'revocations'].includes(r.tab), r.tab);
    for (const c of s.checks) assert.ok(c.check && c.result && c.fix, `${s.id}: ${c.check}`);
  }
  assert.deepEqual([...T.ISSUERS.map(i => i.issuer)],['adcs', 'openbao', 'letsencrypt']);
});

test('every check a certificate, Windows or issuer test can report has a "what to do" entry', () => {
  const names = [...new Set([...checkNames(), 'Root in stores', 'Intermediate in stores', 'Delta CRL', 'Validate'])];
  assert.ok(names.length > 15, 'found the check names');
  for (const n of names) assert.ok(handled.some(h => h.startsWith(n) || n.startsWith(h)), `no troubleshooting entry for check "${n}"`);
});

test('the Troubleshooting page is under Tests, loads its content before app.js and has a renderer', () => {
  const html = read('public/index.html'), app = read('public/app.js');
  assert.match(html, /<a class="nav-item" href="#troubleshooting" data-tab="troubleshooting"><span data-nav-icon="wrench"><\/span>Troubleshooting<\/a>/);
  assert.ok(html.indexOf('data-tab="troubleshooting"') > html.indexOf('data-section="tests"'));
  assert.ok(html.indexOf('troubleshooting.js') < html.indexOf('src="app.js"'));
  assert.match(app, /troubleshooting: renderTroubleshooting/);
});

test('Issued and Secrets column order, with no days column', () => {
  const app = read('public/app.js');
  const keys = fn => { const body = app.slice(app.indexOf(`function ${fn}(`), app.indexOf('\n}\n', app.indexOf(`function ${fn}(`)));
    return [...body.matchAll(/\{ key: '([a-z]+)', label:|\b(statusCol|nameCol|providerCol)\b(?=,|\n)/g)].map(m => m[1] || { statusCol: 'status', nameCol: 'name', providerCol: 'provider' }[m[2]]); };
  assert.deepEqual(keys('renderIssued'), ['status', 'expires', 'provider', 'issuer', 'name', 'installed', 'key']);
  assert.deepEqual(keys('renderSecrets'), ['status', 'expires', 'kind', 'where', 'scope', 'name', 'changed', 'rotate']);
});

test('discovery settings for the Discovery page text come from the ct and tlsscan config', async () => {
  const { discoverySettings } = await import('../server/index.mjs');
  const d = discoverySettings({ ct: { domains: ['example.com'], expectedIssuers: ["Let's Encrypt"] }, tlsscan: { targets: [{ cidr: '192.0.2.0/24', ports: [443, 636] }, { host: 'nas.example.test' }], timeoutMs: 900 } });
  assert.deepEqual(d, { domains: ['example.com'], includeSubdomains: true, expectedIssuers: ["Let's Encrypt"],
    targets: [{ target: '192.0.2.0/24', ports: [443, 636] }, { target: 'nas.example.test', ports: [443] }], timeoutMs: 900, throttle: 64 });
  assert.deepEqual(discoverySettings({}).targets, []);
});
