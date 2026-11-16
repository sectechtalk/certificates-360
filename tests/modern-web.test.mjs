// Modern Web Guidance pass (2026-11-15), as in e-360 #50-#54: real buttons for everything clickable, toggletips in place
// of hover-only title tooltips, visible keyboard focus, named shadow tokens and a Windows high contrast block.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = f => readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
const app = read('app.js'), html = read('index.html'), css = read('style.css');

test('nothing clickable is an <a> without href or a bare <div>; rows open from a real button', () => {
  assert.doesNotMatch(app, /el\('a', \{ onclick/, 'in-page actions are <button class="link-button">');
  assert.doesNotMatch(app, /el\('(div|span)', \{[^}]*onclick: \(\) =>/, 'no clickable divs or spans (stopPropagation wrappers are fine)');
  assert.match(app, /if \(onRow && i === 0\) rowOpener\(td\)/);
  assert.match(app, /function rowOpener\(td\) \{\n  const open = el\('button', \{ type: 'button', class: 'row-open' \}\);/);
  assert.match(app, /'aria-sort': g\.sort\.dir > 0 \? 'ascending' : 'descending'/, 'sorted column says so to screen readers');
});

test('no hover-only title tooltips; explanations are toggletips', () => {
  assert.doesNotMatch(html, /\stitle="/);
  assert.doesNotMatch(app, /\btitle: /);
  assert.match(html, /<button type="button" class="tip" popovertarget="tip-platform" aria-label="More about Windows device certificates">\?<\/button><span id="tip-platform" class="tip-text" popover role="tooltip">/);
  assert.match(app, /const tip = \(label, text\) =>/);
});

test('focus is always visible, shadows are named tokens, and high contrast mode keeps every state visible', () => {
  assert.match(css, /input:focus-visible, select:focus-visible, button:focus-visible[^{]*\{ outline:2px solid var\(--accent\)/);
  assert.doesNotMatch(css, /rgba\(0,0,0/, 'shadows use --shadow-md');
  assert.match(css, /@media \(forced-colors: active\) \{/);
  assert.match(css, /button\.tile\[aria-pressed="true"\][^{]*\{ outline:2px solid Highlight/);
});
