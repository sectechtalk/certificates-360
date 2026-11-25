// 360 look-and-feel standard (2026-11-15): Inter, the shared type scale and colours, the magenta Certificates accent,
// the 360 app switcher under the brand, a theme toggle that follows the OS, and a menu drawer at phone width.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import vm from 'node:vm';
import { switcherHtml } from '../public/shell.js';
import { APPS_360 } from '../public/360-apps.js';

const url = f => new URL(`../public/${f}`, import.meta.url);
const read = f => readFileSync(url(f), 'utf8');
const base = read('360-base.css'), css = read('style.css'), html = read('index.html'), app = read('app.js');

test('360-base.css: seven-step type scale with a 12px floor, self-hosted Inter, shared colour tokens', () => {
  const steps = { xs: '.75rem', sm: '.8125rem', base: '.875rem', md: '1rem', lg: '1.25rem', xl: '1.5rem', '2xl': '1.875rem' };
  for (const [name, size] of Object.entries(steps)) assert.match(base, new RegExp(`--text-${name}:${size.replace('.', '\\.')};`));
  assert.match(base, /@font-face\{font-family:Inter;/);
  assert.ok(existsSync(url('fonts/InterVariable.woff2')), 'font file is self-hosted');
  for (const t of ['--bg', '--surface', '--surface-2', '--line', '--fg', '--muted', '--ok', '--warn', '--crit']) assert.match(base, new RegExp(`${t}:#`), t);
});

test('style.css has balanced braces (a stray } makes the browser drop the next rule)', () => {
  let depth = 0;
  for (const ch of css.replace(/\/\*[\s\S]*?\*\//g, '')) { if (ch === '{') depth++; if (ch === '}') depth--; assert.ok(depth >= 0, 'closing brace with nothing open'); }
  assert.equal(depth, 0);
});

test('style.css uses only the type tokens, Inter and weights 400/500/600, and sets the teal accent', () => {
  assert.deepEqual(css.match(/font(?:-size)?:[^;}]*\d(?:px|pt|rem)\b/g) || [], [], 'font sizes outside the scale');
  assert.doesNotMatch(css, /IBM Plex|Sora|Segoe UI|fonts\.googleapis/, 'only Inter');
  assert.deepEqual((css.match(/font-weight:\s*(\d+)/g) || []).filter(w => !/(400|500|600)$/.test(w)), [], 'weights 400/500/600 only');
  assert.match(css, /--accent: #a8236f;/);
  assert.doesNotMatch(css, /var\(--(panel|text|bad)\)/, 'old c-360 colour names are gone');
});

test('index.html loads the shared base before style.css, the theme script in head, and no inline styles (CSP)', () => {
  assert.ok(html.indexOf('href="360-base.css"') > 0 && html.indexOf('href="360-base.css"') < html.indexOf('href="style.css"'));
  assert.match(html, /<script src="theme\.js"><\/script>/);
  assert.match(html, /<script type="module" src="shell\.js"><\/script>/);
  assert.doesNotMatch(html, /style="|<style|fonts\.googleapis/);
  assert.doesNotMatch(app, /font-size:\s*\d/);
});

test('rail: app switcher under the brand, pages are <a href="#tab">, theme toggle, and a menu button', () => {
  const rail = html.slice(html.indexOf('<nav class="rail"'), html.indexOf('</nav>'));
  assert.match(rail, /id="rail" data-rail/);
  assert.ok(rail.indexOf('id="app-switcher"') > rail.indexOf('brand-name'), 'switcher sits under the brand');
  assert.match(rail, /<div id="app-switcher" class="app-switcher" data-app="c-360"><\/div>/);
  assert.match(rail, /<button id="theme-toggle" type="button"/);
  assert.doesNotMatch(rail, /<button data-tab=/);
  const links = [...rail.matchAll(/<a class="nav-item" href="#([a-z]+)" data-tab="([a-z]+)">/g)];
  assert.ok(links.length >= 12);
  for (const m of links) { assert.equal(m[1], m[2]); assert.match(app, new RegExp(`${m[1]}: render`), `page ${m[1]} has a renderer`); }
  assert.match(html, /<button id="nav-toggle" class="nav-toggle" type="button" aria-controls="rail" aria-expanded="false">/);
  assert.match(app, /history\.pushState\(null, '', `#\$\{tab\}`\)/);
  assert.match(app, /addEventListener\('hashchange'/);
});

test('app switcher lists every 360 app, marks Certificates 360 as here, and never links an app with no URL', () => {
  const out = switcherHtml('c-360');
  for (const a of APPS_360) assert.ok(out.includes(a.name), a.name);
  assert.match(out, /<span class="app-switch-item" aria-current="page"><strong>Certificates 360<\/strong>/);
  assert.doesNotMatch(out, /href=""/);
});

test('theme: a stored choice wins, otherwise the OS setting; toggling stores the choice under c360-theme', () => {
  // theme.js is a classic browser script; run it with a CommonJS-style module object to get its API.
  const mod = { exports: {} }; vm.runInNewContext(read('theme.js'), { module: mod, window: undefined }); const t = mod.exports;
  const store = m => ({ getItem: k => m[k] ?? null, setItem: (k, v) => { m[k] = v; } });
  const os = dark => ({ matchMedia: () => ({ matches: dark }) });
  assert.equal(t.KEY, 'c360-theme');
  assert.equal(t.initialTheme(store({}), os(true)), 'dark');
  assert.equal(t.initialTheme(store({ 'c360-theme': 'light' }), os(true)), 'light');
  const m = {}, doc = { documentElement: { dataset: { theme: 'light' } }, getElementById: () => null };
  assert.equal(t.toggleTheme(doc, store(m)), 'dark');
  assert.equal(m['c360-theme'], 'dark');
});

test('rail: collapsible section headers and a unique shared icon for every page (360 rail standard)', async () => {
  const { ICONS_360 } = await import('../public/360-icons.js');
  const rail = html.slice(html.indexOf('<nav class="rail"'), html.indexOf('</nav>'));
  const pages = [...rail.matchAll(/data-tab="([a-z]+)"><span data-nav-icon="([a-z0-9-]+)"><\/span>/g)];
  assert.equal(pages.length, [...rail.matchAll(/class="nav-item/g)].length, 'every page link has an icon');
  const icons = pages.map(m => m[2]);
  assert.deepEqual(icons.filter((n, i) => icons.indexOf(n) !== i), []);
  for (const n of icons) assert.ok(ICONS_360[n], n);
  assert.equal([...rail.matchAll(/<button type="button" class="nav-label" aria-expanded="true" data-section="[a-z-]+"><span>[^<]+<\/span><span class="nav-chevron" aria-hidden="true"><\/span><\/button>/g)].length, 4);
  assert.doesNotMatch(css, /\.nav-(label|item) \{[^}]*font-size/, 'header and link sizes come from 360-base.css');
});
