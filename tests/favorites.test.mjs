// Favorite pages and a menu you can hide (2026-11-29): a star next to the page title, favorites at the top of the menu
// and in a bar under the top bar when the menu is hidden, both remembered in the browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readFavorites, toggleFavorite, readRailHidden, FAV_KEY, RAIL_HIDDEN_KEY } from '../public/favorites.js';

const read = f => readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
const store = m => ({ getItem: k => m[k] ?? null, setItem: (k, v) => { m[k] = v; } });

test('readFavorites keeps saved order, drops duplicates, unknown pages and junk, and survives bad storage', () => {
  const pages = new Set(['expiry', 'risk', 'adcs']);
  assert.deepEqual(readFavorites(store({ [FAV_KEY]: JSON.stringify(['risk', 'gone', 'risk', 7, 'expiry']) }), pages), ['risk', 'expiry']);
  assert.deepEqual(readFavorites(store({ [FAV_KEY]: '{"a":1}' }), pages), []);
  assert.deepEqual(readFavorites(store({ [FAV_KEY]: 'not json' }), pages), []);
  assert.deepEqual(readFavorites(store({}), pages), []);
  assert.deepEqual(readFavorites({ getItem() { throw new Error('blocked'); } }, pages), []);
  assert.deepEqual(readFavorites(null), []);
});

test('toggleFavorite adds at the end and removes in place', () => {
  assert.deepEqual(toggleFavorite(['a'], 'b'), ['a', 'b']);
  assert.deepEqual(toggleFavorite(['a', 'b', 'c'], 'b'), ['a', 'c']);
});

test('readRailHidden is true only for a stored "1"', () => {
  assert.equal(readRailHidden(store({ [RAIL_HIDDEN_KEY]: '1' })), true);
  assert.equal(readRailHidden(store({ [RAIL_HIDDEN_KEY]: '0' })), false);
  assert.equal(readRailHidden(store({})), false);
  assert.equal(readRailHidden({ getItem() { throw new Error('blocked'); } }), false);
});

test('page wiring: star by the title, Hide menu button, favorites in the menu and in a bar, loaded after shell.js', () => {
  const html = read('index.html'), css = read('style.css');
  assert.ok(html.indexOf('src="shell.js"') < html.indexOf('src="favorites.js"'), 'icons are in place before favorites copy the links');
  assert.match(html, /<button id="rail-toggle" class="rail-toggle" type="button" aria-controls="rail" aria-expanded="true">/);
  assert.match(html, /<h1 id="page-title">[^<]*<\/h1>\s*<button id="fav-toggle" class="fav-toggle" type="button" aria-pressed="false">/);
  assert.match(html, /<div id="fav-side" class="side fav-side"[^>]*hidden><\/div>\s*<div class="side">/);
  assert.match(html, /<nav id="fav-bar" class="fav-bar" aria-label="Favorite pages" hidden><\/nav>/);
  assert.match(css, /body\.rail-hidden \.rail \{ display:none; \}/);
  assert.match(css, /@media \(max-width: 680px\) \{ \.rail-toggle \{ display:none; \}/, 'the phone menu drawer keeps working');
});
