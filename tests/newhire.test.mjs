// New hire: the start page for a new certificate owner. Default page, first in the menu, every link opens a real page,
// live checks read the inventory correctly, and the text carries no site details (it ships in the public repo).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const mod = { exports: {} };
vm.runInNewContext(read('public/newhire.js'), { module: mod, globalThis: {} });
const N = mod.exports;
const html = read('public/index.html'), app = read('public/app.js');
const tabs = new Set([...html.matchAll(/data-tab="([a-z]+)"/g)].map(m => m[1]));

test('New hire section on top (Start here, Project setup, Feature requests); the New hire guide under Orientation is the page app.js opens by default', () => {
  const rail = html.slice(html.indexOf('<div class="side">'), html.indexOf('</nav>'));
  assert.deepEqual([...rail.matchAll(/data-tab="([a-z]+)"/g)].slice(0, 4).map(m => m[1]), ['start', 'setup', 'feedback', 'newhire']);
  assert.ok(rail.indexOf('data-section="new-hire"') < rail.indexOf('data-tab="start"') && rail.indexOf('data-section="orientation"') < rail.indexOf('data-tab="newhire"'));
  assert.ok(rail.indexOf('data-tab="newhire"') < rail.indexOf('data-section="inventory"'));
  assert.match(rail, /<a class="nav-item" href="#newhire" data-tab="newhire"><span data-nav-icon="graduation-cap"><\/span>New hire guide<\/a>/);
  assert.match(app, /tab: 'newhire'/);
  assert.match(html, /<h1 id="page-title">New hire guide<\/h1>/);
  assert.ok(html.indexOf('src="start.js"') > 0 && html.indexOf('src="start.js"') < html.indexOf('src="app.js"'), 'Start here and Project setup load before app.js');
  assert.ok(html.indexOf('src="newhire.js"') > 0 && html.indexOf('src="newhire.js"') < html.indexOf('src="app.js"'), 'content loads before app.js');
});

test('every link on the page opens a page that exists, and every Expiry band it picks is a real band', () => {
  const links = [...N.OWN.flatMap(o => o.where), ...N.WEEK.map(w => w.link), ...N.ASKS.flatMap(a => a.links), ...N.TERMS.flatMap(t => t.where),
    ...N.today({ summary: {}, collectors: [] }).map(i => i.link), ...N.estate({ summary: { byProvider: { x: 1 }, tlsEndpoints: 1 }, collectors: [] }).map(f => f.link)];
  assert.ok(links.length > 30);
  for (const l of links) {
    assert.ok(tabs.has(l.tab), `no page "${l.tab}"`);
    assert.ok(l.label, l.tab);
    if (l.band !== undefined) assert.ok(['Expired', '7 days', '30 days', '60 days', '90 days', 'Later'].includes(l.band), l.band);
  }
  for (const t of ['expiry', 'posture', 'discovery', 'issued', 'hsm', 'allocations', 'secrets', 'revocations', 'renewals', 'certtest', 'issuertest', 'troubleshooting', 'collectors'])
    assert.ok(links.some(l => l.tab === t), `the page never points at ${t}`);
  assert.equal(N.WEEK.length, 10);
  assert.equal(new Set(N.WEEK.map(w => w.id)).size, N.WEEK.length, 'week step ids are unique (they key the ticks)');
});

test('today: a healthy inventory needs nothing; problems come out with counts and the right grade', () => {
  const now = Date.parse('2026-11-16T12:00:00Z'), fresh = '2026-11-16T11:00:00Z';
  const healthy = N.today({ summary: { expiryWork: { Later: 5 } }, collectors: [{ collector: 'ct', collectedAt: fresh, errors: [] }] }, [], now);
  assert.equal(healthy.filter(i => i.grade !== 'ok').map(i => i.id).join(), '');
  const inv = {
    summary: { expiryWork: { Expired: 2, '7 days': 1, '30 days': 3 }, secrets: { expired: 1, expiring: 2 }, revocations: { 'Waiting for revocation': 1 }, posture: { byGrade: { bad: 4 } }, shadow: 1 },
    collectors: [{ collector: 'ct', collectedAt: fresh, errors: [] }, { collector: 'luna', collectedAt: fresh, errors: ['login failed'] }, { collector: 'file', collectedAt: '2026-11-14T00:00:00Z', errors: [] }]
  };
  const by = Object.fromEntries(N.today(inv, [{ stage: 'Waiting for issuance' }, { stage: 'Installed' }], now).map(i => [i.id, i]));
  assert.equal(by.collectors.n, 2); assert.equal(by.collectors.grade, 'bad');
  assert.equal(by.expired.n, 2); assert.equal(by.expired.link.band, 'Expired');
  assert.equal(by.soon.n, 4); assert.equal(by.soon.grade, 'bad'); assert.equal(by.soon.link.band, '7 days');
  assert.equal(by.waiting.n, 1); assert.equal(by.revocations.n, 1);
  assert.equal(by.secrets.n, 3); assert.equal(by.secrets.grade, 'bad');
  assert.equal(by.posture.n, 4); assert.equal(by.shadow.n, 1);
  assert.equal(N.today({ summary: {}, collectors: [] })[0].grade, 'bad', 'no collectors at all is the first problem');
});

test('estate names the real providers and counts keys by protection', () => {
  const lines = N.estate({ summary: { certificates: 9, issued: 7, byProvider: { 'AD CS': 5, "Let's Encrypt": 2 }, keys: 3, keysByProtection: { hsm: 2, software: 1 } }, collectors: [{ host: 'A' }, { host: 'A' }] });
  const text = lines.map(l => l.text).join('\n');
  assert.match(text, /AD CS \(5\), Let's Encrypt \(2\)/);
  assert.match(text, /2 in an HSM, 0 in a TPM, 1 in software/);
  assert.match(text, /2 collectors, run from 1 computer\./);
});

test('the page text carries no site details (it ships in the public repo)', () => {
  const deny = JSON.parse(read('tools/public-export.json')).denyTerms;
  const text = read('public/newhire.js').toLowerCase();
  for (const term of deny) assert.ok(!text.includes(term.toLowerCase()), `newhire.js contains "${term}"`);
  assert.doesNotMatch(text, /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/, 'no IP addresses');
});

test('Feature requests sits under New hire and opens r360 with Certificates 360 chosen (owner, 2026-12-04)', () => {
  const page = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(html, /<a class="nav-item" href="#feedback" data-tab="feedback"><span data-nav-icon="bug"><\/span>Feature requests<\/a>/);
  assert.ok(html.indexOf('data-tab="feedback"') < html.indexOf('data-section="inventory"'));
  assert.match(page, /const FEEDBACK_URL = 'http:\/\/localhost:3660\/#feedback\/Certificates%20360';/);
  assert.match(page, /target: '_blank', rel: 'noopener' \}, 'Open the ticket form in r360'\)/);
});

test('Start here and Project setup: rendered by start.js with el() (text only), the update command is there, and nothing private ships', () => {
  const src = read('public/start.js');
  assert.match(app, /start: renderStart, setup: renderSetup,/);
  assert.doesNotMatch(src, /innerHTML|insertAdjacentHTML/);
  assert.match(src, /'git pull; docker compose up -d --build'/);
  assert.match(src, /http:\/\/localhost:3360/);
  const smod = { exports: {} }; vm.runInNewContext(src, { module: smod });
  for (const [, , tab] of smod.exports.START_STEPS) assert.ok(tabs.has(tab), tab);
  const deny = JSON.parse(read('tools/public-export.json')).denyTerms;
  for (const term of deny) assert.ok(!src.toLowerCase().includes(term.toLowerCase()), `start.js contains "${term}"`);
});
