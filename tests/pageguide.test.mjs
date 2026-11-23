// "About this page": every page in the menu opens with what you are looking at, how to use it, examples and why it is
// here; the Collectors page links to a collapsible "Adding a new collector" guide. The text ships in the public repo,
// so it must carry no site details.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const mod = { exports: {} };
vm.runInNewContext(read('public/pageguide.js'), { module: mod, globalThis: {} });
const G = mod.exports;
const html = read('public/index.html'), app = read('public/app.js');
const tabs = [...html.matchAll(/data-tab="([a-z]+)"/g)].map(m => m[1]);
const text = v => (typeof v === 'function' ? v({ publicMaxDaysNow: 200, hostName: 'HOST01' }) : v);

test('every page in the menu has a full guide: what, how to use it (steps), examples and why', () => {
  assert.ok(tabs.length >= 15);
  for (const t of tabs) {
    const g = G.PAGES[t];
    assert.ok(g, `no guide for page "${t}"`);
    assert.ok(text(g.what).length > 120, `${t}: "what" is too thin`);
    assert.ok(Array.isArray(g.use) && g.use.length >= 2, `${t}: needs at least two "how to use it" steps`);
    assert.ok(Array.isArray(g.examples) && g.examples.length >= 1, `${t}: needs an example`);
    assert.ok(text(g.why).length > 60, `${t}: "why" is too thin`);
  }
  assert.deepEqual(Object.keys(G.PAGES).filter(t => !tabs.includes(t)), [], 'no guide for a page that does not exist');
});

test('the guide sits at the top of every page, loads before app.js, and remembers when it is closed', () => {
  assert.ok(html.indexOf('id="guide"') > 0 && html.indexOf('id="guide"') < html.indexOf('id="tiles"'), 'guide is above the tiles');
  assert.ok(html.indexOf('src="pageguide.js"') > 0 && html.indexOf('src="pageguide.js"') < html.indexOf('src="app.js"'));
  assert.match(app, /\$\('guide'\)\.replaceChildren\(pageGuide\(t\)/);
  assert.match(app, /c360\.guide\.closed/);
  assert.match(read('package.json'), /node --check public\/pageguide\.js/);
});

test('Collectors: generic intro, a link at the top to a collapsible "Adding a new collector" guide covering the essentials', () => {
  const c = G.PAGES.collectors;
  assert.match(c.what, /read-only/);
  assert.doesNotMatch(c.what, /pkilab|tlsscan|servicenow|scheduled task on/i, 'intro names no site-specific collector setup');
  assert.match(app, /id: 'add-collector'/);
  assert.match(app, /el\('details', \{ class: 'guide add-collector'/);
  assert.match(app, /collectors: \(\) => el\('p', \{\}, 'Planning to connect a new source\? ', collectorGuideLink\(\)\)/, 'the link is inside the guide at the top');
  const ids = G.COLLECTOR_GUIDE.map(t => t.id);
  for (const id of ['readonly', 'credential', 'where', 'schedule', 'format', 'failure', 'dedupe', 'test']) assert.ok(ids.includes(id), `guide misses "${id}"`);
  const all = G.COLLECTOR_GUIDE.flatMap(t => t.points).join(' ');
  assert.match(all, /c360\.envelope\/1/);
  assert.match(all, /<collector>-<COMPUTER>\.json/);
  assert.match(all, /SPKI SHA-256/);
});

test('the guide text carries no site details (it ships in the public repo)', () => {
  const deny = JSON.parse(read('tools/public-export.json')).denyTerms;
  const body = read('public/pageguide.js').toLowerCase();
  for (const term of deny) assert.ok(!body.includes(term.toLowerCase()), `pageguide.js contains "${term}"`);
  const ips = body.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) || [];
  assert.deepEqual(ips.filter(ip => !ip.startsWith('192.0.2.')), [], 'only the documentation range (RFC 5737)');
});
