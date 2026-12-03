// Favorite pages and a menu you can hide. The star next to the page title adds or removes the
// current page. Favorites show at the top of the left menu; when the menu is hidden ("Hide menu" in the top bar) they
// show as a row of links under the top bar, so they stay one click away. Both choices are remembered in this browser.
// Icon shapes from Lucide v0.460.0 (https://lucide.dev), ISC License, as in 360-icons.js.
export const FAV_KEY = 'c360.favorites'; // gitleaks:allow (a localStorage key name, not a credential)
export const RAIL_HIDDEN_KEY = 'c360.rail.hidden'; // gitleaks:allow (a localStorage key name, not a credential)

const STAR = '<path d="M11.525 2.295a.53.53 0 0 1 .95 0l2.31 4.679a2.123 2.123 0 0 0 1.595 1.16l5.166.756a.53.53 0 0 1 .294.904l-3.736 3.638a2.123 2.123 0 0 0-.611 1.878l.882 5.14a.53.53 0 0 1-.771.56l-4.618-2.428a2.122 2.122 0 0 0-1.973 0L6.396 21.01a.53.53 0 0 1-.77-.56l.881-5.139a2.122 2.122 0 0 0-.611-1.879L2.16 9.795a.53.53 0 0 1 .294-.906l5.165-.755a2.122 2.122 0 0 0 1.597-1.16z"/>';
const PANEL = '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/>';
const svg = body => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${body}</svg>`;

// Saved favorites, in the order they were added, keeping only pages that still exist.
export function readFavorites(storage, pages = null) {
  try {
    const value = JSON.parse(storage?.getItem(FAV_KEY) || '[]');
    if (!Array.isArray(value)) return [];
    const out = [];
    for (const tab of value) if (typeof tab === 'string' && !out.includes(tab) && (!pages || pages.has(tab))) out.push(tab);
    return out;
  } catch { return []; }
}
export function toggleFavorite(list, tab) { return list.includes(tab) ? list.filter(t => t !== tab) : [...list, tab]; }
export function readRailHidden(storage) { try { return storage?.getItem(RAIL_HIDDEN_KEY) === '1'; } catch { return false; } }

export function installFavorites(doc = document) {
  const win = doc.defaultView;
  let storage = null; try { storage = win.localStorage; } catch { /* storage blocked: choices last for this visit */ }
  const save = (key, value) => { try { storage?.setItem(key, value); } catch { /* storage unavailable */ } };
  const side = doc.querySelector('.rail .side:not(.fav-side)');
  const star = doc.getElementById('fav-toggle'), railBtn = doc.getElementById('rail-toggle');
  const railList = doc.getElementById('fav-side'), bar = doc.getElementById('fav-bar');
  if (!side || !star || !railBtn || !railList || !bar) return null;
  const links = () => new Map([...side.querySelectorAll('.nav-item[data-tab]')].map(a => [a.dataset.tab, a]));
  let favs = readFavorites(storage, new Set(links().keys()));
  let hidden = readRailHidden(storage);
  star.innerHTML = `${svg(STAR)}<span class="fav-toggle-text"></span>`;
  railBtn.innerHTML = `${svg(PANEL)}<span class="rail-toggle-text"></span>`;

  const current = () => side.querySelector('.nav-item[aria-current="page"]')?.dataset.tab || null;
  const copyLink = (a, cls) => {
    const c = a.cloneNode(true);
    c.removeAttribute('data-tab'); c.removeAttribute('aria-current'); c.classList.remove('nav-collapsed');
    c.className = cls; c.dataset.fav = a.dataset.tab;
    return c;
  };
  function paint() {
    const map = links(), tab = current(), name = tab && map.get(tab) ? map.get(tab).textContent.trim() : 'this page';
    const on = !!tab && favs.includes(tab);
    star.setAttribute('aria-pressed', String(on));
    star.disabled = !tab;
    star.querySelector('.fav-toggle-text').textContent = on ? 'Favorite' : 'Add to favorites';
    star.title = on ? `Remove ${name} from favorites` : `Add ${name} to favorites`;
    star.setAttribute('aria-label', star.title);

    const items = favs.filter(t => map.has(t));
    railList.replaceChildren();
    if (items.length) {
      const label = doc.createElement('div'); label.className = 'fav-label'; label.textContent = 'Favorites';
      railList.append(label, ...items.map(t => copyLink(map.get(t), 'nav-item')));
    }
    railList.hidden = !items.length;
    bar.replaceChildren(...(items.length ? items.map(t => copyLink(map.get(t), 'fav-chip'))
      : [Object.assign(doc.createElement('span'), { className: 'muted fav-empty', textContent: 'No favorites yet. Open a page and press "Add to favorites" next to its title.' })]));
    for (const a of [...railList.querySelectorAll('[data-fav]'), ...bar.querySelectorAll('[data-fav]')]) {
      if (a.dataset.fav === tab) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    }

    doc.body.classList.toggle('rail-hidden', hidden);
    bar.hidden = !hidden;
    railBtn.setAttribute('aria-expanded', String(!hidden));
    railBtn.querySelector('.rail-toggle-text').textContent = hidden ? 'Show menu' : 'Hide menu';
    railBtn.title = hidden ? 'Show the left menu' : 'Hide the left menu (favorites stay in the bar under the title)';
  }

  star.addEventListener('click', () => { const tab = current(); if (!tab) return; favs = toggleFavorite(favs, tab); save(FAV_KEY, JSON.stringify(favs)); paint(); });
  railBtn.addEventListener('click', () => { hidden = !hidden; save(RAIL_HIDDEN_KEY, hidden ? '1' : '0'); paint(); });
  // app.js marks the open page with aria-current; repaint whenever that moves.
  new win.MutationObserver(paint).observe(side, { subtree: true, attributes: true, attributeFilter: ['aria-current'] });
  // Another tab of c360 changed the favorites or the menu: follow it.
  win.addEventListener('storage', e => {
    if (e.key === FAV_KEY) { favs = readFavorites(storage, new Set(links().keys())); paint(); }
    if (e.key === RAIL_HIDDEN_KEY) { hidden = readRailHidden(storage); paint(); }
  });
  paint();
  return { paint, get favorites() { return [...favs]; }, get hidden() { return hidden; } };
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => installFavorites()); else installFavorites();
}
