// Busy feedback standard (2026-11-21): every button shows it is doing something. Buttons that wait on the server run
// through withBusy (spinner, own wording, disabled, aria-busy, error next to the button); slow server calls from
// anywhere show "Loading…" in the context bar.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = f => readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
const app = read('app.js'), html = read('index.html'), css = read('style.css');

function fakeDom() {
  const byId = {};
  const node = (tag = 'span') => {
    const n = { tag, textContent: '', disabled: false, hidden: false, attrs: {}, classes: new Set(), parentNode: { }, nextElementSibling: null,
      setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, removeAttribute(k) { delete this.attrs[k]; },
      after(x) { x.parentNode = this.parentNode; x.nextElementSibling = this.nextElementSibling; this.nextElementSibling = x; x.prev = this; },
      remove() { if (this.prev) this.prev.nextElementSibling = this.nextElementSibling; } };
    n.classList = { add: c => n.classes.add(c), remove: c => n.classes.delete(c), contains: c => n.classes.has(c) };
    Object.defineProperty(n, 'className', { set(v) { v.split(' ').forEach(c => n.classes.add(c)); } });
    return n;
  };
  byId.activity = node();
  const document = { getElementById: id => byId[id] || null, createElement: node };
  return { document, node, byId };
}
function loadBusy(fetchImpl) {
  const dom = fakeDom();
  const mod = { exports: {} };
  const win = { document: dom.document, fetch: fetchImpl, setTimeout, clearTimeout };
  vm.runInNewContext(read('busy.js'), { module: mod, window: win, setTimeout, clearTimeout });
  return { B: mod.exports, win, dom };
}

test('withBusy: spinner, own wording, disabled and aria-busy while running; label back afterwards', async () => {
  const { B, dom } = loadBusy();
  const btn = dom.node('button'); btn.textContent = 'Refresh';
  let release; const gate = new Promise(r => { release = r; });
  const run = B.withBusy(btn, 'Refreshing…', () => gate.then(() => 42));
  assert.equal(btn.textContent, 'Refreshing…');
  assert.ok(btn.disabled && btn.classes.has('busy'));
  assert.equal(btn.getAttribute('aria-busy'), 'true');
  assert.equal(dom.byId.activity.textContent, 'Refreshing…');
  assert.equal(dom.byId.activity.hidden, false);
  assert.equal(await B.withBusy(btn, 'Refreshing…', () => 'second'), undefined, 'a second press while busy is ignored');
  release();
  assert.equal(await run, 42);
  assert.equal(btn.textContent, 'Refresh');
  assert.ok(!btn.disabled && !btn.classes.has('busy'));
  assert.equal(btn.getAttribute('aria-busy'), null);
  assert.equal(dom.byId.activity.hidden, true);
});

test('withBusy: a failure restores the button and says why next to it; the next press clears it', async () => {
  const { B, dom } = loadBusy();
  const btn = dom.node('button'); btn.textContent = 'Trust';
  await B.withBusy(btn, 'Trusting…', async () => { throw new Error('HTTP 500'); });
  assert.equal(btn.textContent, 'Trust');
  assert.equal(btn.disabled, false);
  assert.equal(btn.nextElementSibling.textContent, 'Failed: HTTP 500');
  assert.equal(btn.nextElementSibling.getAttribute('role'), 'alert');
  await B.withBusy(btn, 'Trusting…', async () => {});
  assert.ok(!btn.nextElementSibling, 'old error removed');
});

test('a slow server call from any button shows "Loading…" in the context bar', async () => {
  let release; const gate = new Promise(r => { release = r; });
  const { win, dom, B } = loadBusy(() => gate);
  const p = win.fetch('/api/inventory');
  assert.equal(dom.byId.activity.textContent, '');
  await new Promise(r => setTimeout(r, B.ACTIVITY_DELAY_MS + 50));
  assert.equal(dom.byId.activity.textContent, 'Loading…');
  release({ ok: true });
  await p;
  assert.equal(dom.byId.activity.hidden, true);
});

test('page wiring: busy.js loads before app.js, the context bar has a status line, the first load says so', () => {
  assert.ok(html.indexOf('src="busy.js"') > 0 && html.indexOf('src="busy.js"') < html.indexOf('src="app.js"'));
  assert.match(html, /id="activity"[^>]*role="status"/);
  assert.match(html, /busy-text">Loading the inventory…/);
  assert.match(css, /button\.busy::before/);
  assert.match(css, /prefers-reduced-motion: reduce\) \{ button\.busy::before/);
});

test('every button that changes something on the server shows busy feedback with its own wording', () => {
  const lines = app.split('\n');
  const posts = lines.map((l, i) => [l, i]).filter(([l]) => /method: 'POST'/.test(l) && !/async function postJson/.test(lines[lines.indexOf(l) - 1] || ''));
  assert.ok(posts.length >= 4);
  for (const [l, i] of posts) {
    if (/^\s*const res = await fetch\(url,/.test(l)) continue;   // postJson itself
    const before = lines.slice(Math.max(0, i - 4), i + 1).join('\n');
    assert.match(before, /withBusy\(/, `POST without withBusy near line ${i + 1}: ${l.trim().slice(0, 80)}`);
  }
  for (const w of ['Refreshing…', 'Checking CRL and OCSP…', 'Trusting…', 'Removing…', 'Creating renewal…', 'Cancelling…', 'Testing certificate…']) assert.ok(app.includes(w), w);
  assert.match(app, /markBusy\(b, `\$\{label\.replace\(\/\^Test \/, 'Testing '\)\}…`\)/, 'issuer tests say "Testing AD CS…"');
  assert.doesNotMatch(app, /'Running\.\.\.'|'Creating\.\.\.'|\.\.\.` : label/, 'old plain "..." labels are gone');
});
