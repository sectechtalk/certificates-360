// c360 dashboard. Plain JS, no framework. Text is always inserted with textContent (no innerHTML from data).
const state = { inv: null, hostName: 'the Docker host', tab: 'newhire', band: '', grids: {}, test: { certId: null, script: 'full', result: null, running: false, q: '' }, issuer: {} };
const $ = id => document.getElementById(id);
// Busy feedback for every button that waits on the server (public/busy.js): spinner, action wording, no double press.
const { withBusy, markBusy, track } = window.C360_BUSY;

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') n.className = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
  return n;
}
const badge = (text, cls) => el('span', { class: `badge ${cls}` }, text);
// Toggletip: a "?" button that shows a short explanation on click, tap or Enter, in place of a title="" tooltip that
// keyboard and touch users never see (Modern Web Guidance: interest-triggered-tooltips). Declarative Popover API.
let tipSeq = 0;
const tip = (label, text) => { const id = `tip-${++tipSeq}`; return [el('button', { type: 'button', class: 'tip', popovertarget: id, 'aria-label': `More about ${label}` }, '?'), el('span', { id, class: 'tip-text', popover: '', role: 'tooltip' }, text)]; };
// A control that looks like a link but acts in the page: a real <button>, so it is in the Tab order and works with Enter.
const linkButton = (text, onclick) => el('button', { type: 'button', class: 'link-button', onclick }, text);
const ROW_LIMIT = 500;   // thousands of lab certificates (OpenBao) would freeze the browser; search/filter narrows the rest
function capped(all, table) {
  if (all.length <= ROW_LIMIT) return table;
  return el('div', {}, el('div', { class: 'empty' }, `Showing ${ROW_LIMIT} of ${all.length}, soonest expiry first. Search or filter to narrow.`), table);
}
const day = iso => (iso ? iso.slice(0, 10) : '');

async function load() {
  try { const h = await (await fetch('/api/health')).json(); if (h.hostName) state.hostName = h.hostName; } catch { /* keep default */ }
  const res = await fetch('/api/inventory');
  state.inv = await res.json();
  try { const r = await (await fetch('/api/renewals')).json(); state.renewals = r.renewals || []; state.serverUrl = r.serverUrl; state.agentScript = r.agentScript; } catch { state.renewals = []; }
  try { state.agents = (await (await fetch('/api/agents')).json()).agents || []; } catch { state.agents = []; }
  await loadAdcsExtras();
  await loadDetections();
  await loadRisk();
  await loadPqc();
  try { state.collect = await (await fetch('/api/collect')).json(); } catch { state.collect = null; }
  $('generated').textContent = `Built ${new Date(state.inv.generatedAt).toLocaleString()}`;
  const providers = Object.keys(state.inv.summary.byProvider || {}).sort();
  const sel = $('source'), cur = sel.value;
  sel.replaceChildren(el('option', { value: '' }, 'All providers'), ...providers.map(s => el('option', { value: s }, s)));
  sel.value = providers.includes(cur) ? cur : '';
  state.guideStale = true;
  render();
}

function tiles() {
  const s = state.inv.summary, issued = state.inv.certificates.filter(c => c.issued);
  const n = st => issued.filter(c => c.status === st).length;
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  $('tiles').replaceChildren(
    t(s.issued, 'Issued by providers'),
    t(n('Expired'), 'Issued, expired', n('Expired') ? 'bad' : ''),
    t(n('Expiring'), 'Issued, expiring in 30 days', n('Expiring') ? 'warn' : ''),
    t(n('Revoked'), 'Issued, revoked', n('Revoked') ? 'bad' : ''),
    t(s.hsmKeys, 'HSM keys', 'ok'),
    t(s.allocated, 'Certificates installed somewhere'),
    t(s.shared, 'Shared (2+ places)', s.shared ? 'warn' : ''));
}

const BANDS = ['Expired', '7 days', '30 days', '60 days', '90 days', 'Later'];
const BAND_LABEL = { Expired: 'Expired, still installed or CA', '7 days': 'In 7 days', '30 days': 'In 8-30 days', '60 days': 'In 31-60 days', '90 days': 'In 61-90 days', Later: 'Later than 90 days' };
const GRADE_CLASS = { bad: 'bad', warn: 'warn', info: 'info', ok: '' };
function expiryTiles() {
  const work = state.inv.summary.expiryWork || {};
  const grade = { Expired: 'bad', '7 days': 'bad', '30 days': 'warn', '60 days': 'info', '90 days': 'info', Later: '' };
  $('tiles').replaceChildren(...BANDS.map(b => {
    const n = work[b] || 0;
    const tile = el('button', { type: 'button', class: `tile ${n && grade[b] ? grade[b] : ''}${state.band === b ? ' picked' : ''}`, 'aria-pressed': String(state.band === b),
      onclick: () => { state.band = state.band === b ? '' : b; render(); } },
      el('div', { class: 'n' }, n), el('div', { class: 'l' }, BAND_LABEL[b]));
    return tile;
  }), el('div', { class: 'tile' }, el('div', { class: 'n' }, state.inv.summary.manualRenewals || 0), el('div', { class: 'l' }, 'Need a manual renewal (not ACME or Windows)')),
  el('div', { class: 'tile' }, el('div', { class: 'n' }, state.inv.summary.expiredHistory || 0), el('div', { class: 'l' }, 'Expired, not installed anywhere (history, hidden)')));
}

function postureTiles() {
  const p = state.inv.summary.posture || {}, g = p.byGrade || {}, ch = p.byCheck || {};
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v ?? '\u2013'), el('div', { class: 'l' }, l));
  const pct = v => (v === null || v === undefined ? '\u2013' : `${v}%`);
  $('tiles').replaceChildren(
    t(p.graded, 'Certificates graded'),
    t(g.bad || 0, 'Bad', g.bad ? 'bad' : ''),
    t(g.warn || 0, 'Warn', g.warn ? 'warn' : ''),
    t(pct(p.publicAutomatedPct), `Public certificates renewed automatically (${p.publicCount || 0})`, p.publicAutomatedPct === 100 ? 'ok' : p.publicCount ? 'warn' : ''),
    t(pct(p.automatedPct), 'All certificates renewed automatically'),
    t(pct(p.hardwareKeyPct), 'Private keys in an HSM or TPM'),
    t(ch['Shared'] || 0, 'Shared across machines', ch['Shared'] ? 'warn' : ''),
    t(p.quantumVulnerable || 0, 'RSA or ECC keys (post-quantum migration list)', 'info'));
}

function tlsRows() {
  // One row per server that answered the sweep (target "ip:port"), with the certificate it presented.
  const rows = [];
  for (const c of state.inv.certificates) for (const o of c.observations) if (o.collector === 'tlsscan' && o.target) rows.push({ target: o.target, cert: c });
  return rows.sort((a, b) => a.target.localeCompare(b.target, undefined, { numeric: true }));
}
function discoveryTiles() {
  const s = state.inv.summary, rows = tlsRows();
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  const only = rows.filter(r => r.cert.sources.every(x => x === 'tlsscan')).length;
  const selfSigned = rows.filter(r => r.cert.selfSigned).length;
  const bad = rows.filter(r => r.cert.daysRemaining < 0).length;
  $('tiles').replaceChildren(
    t(s.shadow || 0, 'Shadow certificates (public, unaccounted for)', s.shadow ? 'warn' : 'ok'),
    t(rows.length, 'TLS endpoints answering the sweep'),
    t(only, 'Endpoint certificates no other collector knows', only ? 'warn' : ''),
    t(selfSigned, 'Endpoints with a self-signed certificate', selfSigned ? 'info' : ''),
    t(bad, 'Endpoints serving an expired certificate', bad ? 'bad' : ''));
}

function matches(text) {
  const q = $('q').value.trim().toLowerCase();
  return !q || text.toLowerCase().includes(q);
}

function certRows(base) {
  const prov = $('source').value, st = $('status').value, hideCa = $('hideCa').checked, hidePlatform = $('hidePlatform').checked;
  return base.filter(c => (!prov || c.provider === prov) && (!st || c.status === st) && !(hideCa && c.isCA) && !(hidePlatform && c.platform)
    && matches([c.subject, c.commonName, c.issuer, ...(c.dnsNames || [])].join(' ')));
}

// ---- Grid: every column header is a dropdown with sort, a text search and a checkbox list of its values ----
// col = { key, label, values: row => string[] (filter values), sort: row => number|string, cell: row => Node|string, num }
const BLANK = '(blank)';
function gridState(id) { return (state.grids[id] ||= { sort: null, filters: {}, menu: null, search: '' }); }
function colValues(col, r) { const v = col.values(r); return (Array.isArray(v) ? v : [v]).map(x => (x === null || x === undefined || x === '' ? BLANK : String(x))); }
function applyGrid(id, rows, cols) {
  const g = gridState(id);
  let out = rows.filter(r => cols.every(col => { const f = g.filters[col.key]; return !f || colValues(col, r).some(v => f.has(v)); }));
  if (g.sort) {
    const col = cols.find(c => c.key === g.sort.key);
    if (col) {
      const key = col.sort || (r => colValues(col, r).join(', ').toLowerCase());
      out = [...out].sort((x, y) => { const a = key(x), b = key(y); return (a < b ? -1 : a > b ? 1 : 0) * g.sort.dir; });
    }
  }
  return out;
}
function grid(id, rows, cols, onRow, empty) {
  const g = gridState(id);
  const shown = applyGrid(id, rows, cols), page = shown.slice(0, ROW_LIMIT);
  const head = cols.map(col => {
    const active = g.filters[col.key] || g.sort?.key === col.key;
    const th = el('th', { class: active ? 'filtered' : '', ...(g.sort?.key === col.key ? { 'aria-sort': g.sort.dir > 0 ? 'ascending' : 'descending' } : {}) },
      el('button', { type: 'button', class: 'colbtn', 'aria-haspopup': 'true', onclick: e => { e.stopPropagation(); g.menu = g.menu === col.key ? null : col.key; g.search = ''; render(); } },
        col.label, g.sort?.key === col.key ? (g.sort.dir > 0 ? ' \u25B2' : ' \u25BC') : '', g.filters[col.key] ? ' \u29E9' : '', ' \u25BE'));
    if (g.menu === col.key) {
      // Fixed position so the table's scroll box can't clip it; placed under the header once it's on screen.
      const m = colMenu(id, rows, cols, col);
      th.append(m);
      requestAnimationFrame(() => { const b = th.getBoundingClientRect(); m.style.top = `${b.bottom + 2}px`; m.style.left = `${Math.max(8, Math.min(b.left, innerWidth - 390))}px`; });
    }
    return th;
  });
  const table = el('table', {}, el('thead', {}, el('tr', {}, head)),
    el('tbody', {}, page.map(r => el('tr', onRow ? { onclick: () => onRow(r) } : {}, cols.map((col, i) => {
      const td = el('td', col.num ? { class: 'num' } : {}, col.cell ? col.cell(r) : colValues(col, r).join(', '));
      if (onRow && i === 0) rowOpener(td);
      return td;
    })))));
  const filtered = Object.keys(g.filters).length;
  const bar = el('div', { class: 'gridbar small' }, `${shown.length} of ${rows.length} rows`, shown.length > ROW_LIMIT ? `, showing the first ${ROW_LIMIT}` : '',
    filtered ? ' \u00B7 ' : '', filtered ? linkButton('Clear all column filters', () => { g.filters = {}; render(); }) : null);
  return el('div', {}, bar, shown.length ? table : el('div', {}, table, el('div', { class: 'empty' }, empty || 'No rows match.')));
}
// The row opener (Modern Web Guidance: html, "clickable rows"): a real button in the first cell, so keyboard and screen
// reader users can open a row. The first cell's text becomes the button; a cell that already holds a link or button keeps
// it and gets a separate "Open details" button. A click on the button bubbles to the row's own click handler.
function rowOpener(td) {
  const open = el('button', { type: 'button', class: 'row-open' });
  if (td.querySelector('a, button, input, select')) { open.classList.add('row-open-extra'); open.append(el('span', { class: 'sr-only' }, 'Open details')); td.prepend(open); return; }
  open.append(...td.childNodes, el('span', { class: 'sr-only' }, ', open details'));
  td.append(open);
}
function colMenu(id, rows, cols, col) {
  const g = gridState(id);
  // Values offered = values present after the OTHER columns' filters (like Excel).
  const others = rows.filter(r => cols.every(c => c === col || !g.filters[c.key] || colValues(c, r).some(v => g.filters[c.key].has(v))));
  const counts = new Map();
  for (const r of others) for (const v of new Set(colValues(col, r))) counts.set(v, (counts.get(v) || 0) + 1);
  const all = [...counts.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const cur = g.filters[col.key] || new Set(all);
  const q = g.search.toLowerCase();
  const visible = all.filter(v => !q || v.toLowerCase().includes(q)).slice(0, 300);
  const set = next => { if (next.size === all.length || !all.some(v => !next.has(v))) delete g.filters[col.key]; else g.filters[col.key] = next; render(); };
  const search = el('input', { type: 'search', placeholder: `Search ${col.label}`, value: g.search, 'aria-label': `Search ${col.label} values` });
  search.addEventListener('input', () => { g.search = search.value; render(); const n = document.querySelector('.colmenu input[type=search]'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } });
  const allBox = el('input', { type: 'checkbox' });
  allBox.checked = visible.every(v => cur.has(v));
  allBox.addEventListener('change', () => { const n = new Set(cur); visible.forEach(v => (allBox.checked ? n.add(v) : n.delete(v))); set(n); });
  const menu = el('div', { class: 'colmenu', onclick: e => e.stopPropagation() },
    el('div', { class: 'row' },
      el('button', { type: 'button', onclick: () => { g.sort = { key: col.key, dir: 1 }; g.menu = null; render(); } }, col.num ? 'Sort low \u2192 high' : 'Sort A \u2192 Z'),
      el('button', { type: 'button', onclick: () => { g.sort = { key: col.key, dir: -1 }; g.menu = null; render(); } }, col.num ? 'Sort high \u2192 low' : 'Sort Z \u2192 A')),
    search,
    el('label', { class: 'opt' }, allBox, q ? ' (Select all search results)' : ' (Select all)'),
    el('div', { class: 'opts' }, visible.map(v => {
      const box = el('input', { type: 'checkbox' });
      box.checked = cur.has(v);
      box.addEventListener('change', () => { const n = new Set(cur); box.checked ? n.add(v) : n.delete(v); set(n); });
      return el('label', { class: 'opt' }, box, ` ${v} `, el('span', { class: 'small' }, `(${counts.get(v)})`));
    }), all.length > visible.length && !q ? el('div', { class: 'small' }, `${all.length - visible.length} more: type to search`) : null),
    el('div', { class: 'row' },
      el('button', { type: 'button', onclick: () => { delete g.filters[col.key]; if (g.sort?.key === col.key) g.sort = null; g.menu = null; render(); } }, 'Clear'),
      el('button', { type: 'button', onclick: () => { g.menu = null; render(); } }, 'Close')));
  return menu;
}
document.addEventListener('click', () => { let changed = false; for (const g of Object.values(state.grids)) if (g.menu) { g.menu = null; changed = true; } if (changed) render(); });

const statusCol = { key: 'status', label: 'Status', values: c => c.status, cell: c => badge(c.status, `s-${c.status}`) };
const nameCol = { key: 'name', label: 'Name', values: c => c.commonName || c.subject || '(no subject)',
  cell: c => el('span', {}, c.commonName || c.subject || '(no subject)', c.isCA ? el('span', { class: 'small' }, '  CA') : null,
    c.dnsNames?.length > 1 ? el('div', { class: 'small' }, c.dnsNames.slice(0, 3).join(', ')) : null) };
const providerCol = { key: 'provider', label: 'Provider', values: c => c.provider };

function renderIssued() {
  return grid('issued', certRows(state.inv.certificates.filter(c => c.issued)), [
    statusCol,
    { key: 'expires', label: 'Expires', values: c => day(c.notAfter), sort: c => c.notAfter || '' },
    providerCol,
    { key: 'issuer', label: 'Issuer', values: c => c.issuerCommonName || c.issuer },
    nameCol,
    { key: 'installed', label: 'Installed', values: c => (c.allocations.length ? `${c.allocations.length} place${c.allocations.length > 1 ? 's' : ''}${c.shared ? ' (shared)' : ''}` : 'not found'), sort: c => c.allocations.length,
      cell: c => el('span', {}, c.allocations.length ? `${c.allocations.length} place${c.allocations.length > 1 ? 's' : ''}` : el('span', { class: 'small' }, 'not found'), c.shared ? ' ' : null, c.shared ? badge('shared', 's-Expiring') : null) },
    { key: 'key', label: 'Key', values: c => c.keyProtection || 'unknown', cell: c => c.keyProtection ? badge(c.keyProtection, `p-${c.keyProtection}`) : el('span', { class: 'small' }, 'unknown') }
  ], showCert, 'No issued certificates match.');
}

function renderExpiry() {
  const showDone = $('showDone').checked;
  const base = state.inv.certificates.filter(c => (showDone || (c.status !== 'Revoked' && !c.replacedBy && !c.expiredHistory)) && (!state.band || c.expiryBand === state.band));
  const byId = new Map(state.inv.certificates.map(c => [c.id, c]));
  return el('div', {},
    grid('expiry', certRows(base), [
      { key: 'band', label: 'Expires', values: c => (c.replacedBy ? 'Replaced' : c.status === 'Revoked' ? 'Revoked' : c.expiredHistory ? 'Expired, not installed' : BAND_LABEL[c.expiryBand]), sort: c => c.daysRemaining ?? 1e9,
        cell: c => c.replacedBy ? badge('Replaced', 's-Valid') : c.status === 'Revoked' ? badge('Revoked', 's-Revoked') : c.expiredHistory ? badge('Expired, not installed', 'g-ok') : badge(BAND_LABEL[c.expiryBand], `g-${c.expiryGrade}`) },
      { key: 'days', label: 'Days', values: c => c.daysRemaining, sort: c => c.daysRemaining ?? -1e9, num: true },
      { key: 'date', label: 'Date', values: c => day(c.notAfter), sort: c => c.notAfter || '' },
      nameCol,
      { key: 'provider', label: 'Provider / issuer', values: c => c.provider || c.issuerCommonName || c.issuer },
      { key: 'renewal', label: 'Renewal', values: c => c.renewal, cell: c => c.renewal === 'Manual' ? badge('Manual', 's-Expiring') : el('span', { class: 'small' }, c.renewal) },
      { key: 'key', label: 'Key', values: c => c.keyProtection || 'unknown', cell: c => c.keyProtection ? badge(c.keyProtection, `p-${c.keyProtection}`) : el('span', { class: 'small' }, 'unknown') },
      { key: 'computer', label: 'Installed on', values: c => (c.allocations.length ? [...new Set(c.allocations.map(a => a.host))] : ['not found']),
        cell: c => c.allocations.length ? el('span', {}, [...new Set(c.allocations.map(a => a.host))].join(', '), c.shared ? ' ' : null, c.shared ? badge('shared', 's-Expiring') : null) : el('span', { class: 'small' }, 'not found') },
      { key: 'seen', label: 'Seen by', values: c => c.sources, cell: c => el('span', { class: 'small' }, c.sources.join(', ')) },
      { key: 'replaced', label: 'Replaced by', values: c => (c.replacedBy ? `expires ${day(byId.get(c.replacedBy)?.notAfter)}` : ''), cell: c => c.replacedBy
        ? linkButton(`newer, expires ${day(byId.get(c.replacedBy)?.notAfter)}`, e => { e.stopPropagation(); showCert(byId.get(c.replacedBy)); }) : '' }
    ], showCert, state.band ? `No certificates in the band "${BAND_LABEL[state.band]}".` : 'No certificates match.'));
}

const GRADE_ORDER = { bad: 0, warn: 1, info: 2, ok: 3 };
function renderPosture() {
  const p = state.inv.summary.posture || {};
  const graded = state.inv.certificates.filter(c => c.posture);
  const life = c => (c.notBefore ? Math.round((Date.parse(c.notAfter) - Date.parse(c.notBefore)) / 86400000) : null);
  const isPub = c => c.provider === "Let's Encrypt" || (c.sources || []).includes('ct');
  return el('div', {},
    grid('posture', certRows(graded), [
      { key: 'grade', label: 'Grade', values: c => c.posture.grade, sort: c => GRADE_ORDER[c.posture.grade], cell: c => badge(c.posture.grade.toUpperCase(), `g-${c.posture.grade}`) },
      nameCol,
      { key: 'provider', label: 'Provider / issuer', values: c => c.provider || c.issuerCommonName || c.issuer },
      { key: 'findings', label: 'Findings', values: c => (c.posture.findings.length ? c.posture.findings.map(f => f.check) : ['none']), sort: c => c.posture.findings.length,
        cell: c => c.posture.findings.length ? el('div', { class: 'small' }, c.posture.findings.map(f => el('div', {}, badge(f.check, `g-${f.sev}`), ` ${f.detail}`))) : el('span', { class: 'small' }, 'none') },
      { key: 'alg', label: 'Key', values: c => c.keyAlgorithm },
      { key: 'prot', label: 'Protection', values: c => c.keyProtection || 'unknown', cell: c => c.keyProtection ? badge(c.keyProtection, `p-${c.keyProtection}`) : el('span', { class: 'small' }, 'unknown') },
      { key: 'life', label: 'Lifetime (days)', values: c => life(c), sort: c => life(c) ?? -1, num: true },
      { key: 'renewal', label: 'Renewal', values: c => c.renewal },
      { key: 'public', label: 'Public', values: c => (isPub(c) ? 'yes' : 'no') }
    ], showCert, 'No graded certificates match.'));
}

// How discovery works, from the live container config (/api/inventory -> discovery), so the text names what it really looks at.
function discoveryHowTo() {
  const d = state.inv.discovery || { domains: [], expectedIssuers: [], targets: [], includeSubdomains: true, timeoutMs: 1500, throttle: 64, collectMinutes: null };
  const every = d.collectMinutes ? (d.collectMinutes === 60 ? 'every hour' : `every ${d.collectMinutes} minutes`) : 'when a collection runs (the container schedule is off: C360_COLLECT_MINUTES)';
  const list = a => (a.length ? a.join(', ') : 'none set');
  const ports = [...new Set(d.targets.flatMap(t => t.ports))].sort((a, b) => a - b);
  const ct = state.inv.collectors.find(c => c.collector === 'ct');
  return el('div', { class: 'howto' },
    el('h2', {}, 'How discovery works here'),
    el('p', {}, `Discovery looks for certificates nobody told c360 about, two ways, both run by the c360 container on ${state.hostName} ${every}, both read-only. `,
      el('strong', {}, 'Certificate Transparency (CT) logs: '),
      `every publicly trusted CA must publish each certificate it issues to public CT logs before browsers accept it, so the logs are a complete list of public certificates for a domain no matter who requested them. The ct collector asks Cert Spotter (api.certspotter.com, free tier, no account) for every certificate issued for ${list(d.domains)}${d.domains.length && d.includeSubdomains ? ' and all subdomains' : ''}, pages through all of them, and keeps each certificate with its public key hash.`),
    el('p', {}, el('strong', {}, 'Shadow certificates: '),
      `c360 then matches each one against everything the other collectors found, by certificate fingerprint and by public key (SPKI SHA-256), the same link it uses to tie a certificate to the HSM or TPM key that holds its private half. A live, unrevoked, non-CA certificate from the logs becomes a shadow certificate when no collector finds it installed anywhere and no key collector holds its key, or when a CA other than your expected public CAs (${list(d.expectedIssuers)}) issued it. Either someone got a certificate outside your process, or it lives somewhere c360 has no collector for yet.`),
    el('p', {}, el('strong', {}, 'TLS sweep of your networks: '),
      `CT only sees public certificates. For internal ones, the tlsscan collector connects to every address in ${list(d.targets.map(t => t.target))} on port${ports.length === 1 ? '' : 's'} ${list(ports)} (${d.timeoutMs} ms timeout per address, ${d.throttle ?? 64} at a time), completes a TLS handshake and records the certificate the server presents. It sends a TLS hello and nothing else: no HTTP request, no login, and it accepts any certificate only to read it. `,
      'Each certificate found is filed under the server that presented it (the Allocations page counts it as installed there) and merged with the same certificate seen by other collectors. "Only this sweep" below means no other collector knows that certificate: usually a self-signed appliance certificate, or a server whose certificate store c360 does not read yet. The sweep sees only the server (leaf) certificate, not the intermediates the server sends.'),
    el('p', { class: 'small' }, `Last CT lookup: ${ct ? `${new Date(ct.collectedAt).toLocaleString()}${ct.errors.length ? ` (errors: ${ct.errors.join(' | ')})` : ''}` : 'not run yet'}. Settings: ct and tlsscan in the container config (config/c360.container.json). Each run replaces the previous result, so a certificate that disappears from a server drops off on the next sweep.`));
}
function renderDiscovery() {
  const shadow = state.inv.certificates.filter(c => c.shadow?.length && matches([c.subject, c.commonName, c.issuer, ...(c.dnsNames || [])].join(' ')));
  const tls = tlsRows().filter(r => matches([r.target, r.cert.subject, r.cert.commonName, r.cert.issuer, ...(r.cert.dnsNames || [])].join(' ')));
  const scanned = state.inv.collectors.find(c => c.collector === 'tlsscan');
  return el('div', {},
    el('h2', { class: 'pad' }, 'Shadow certificates'),
    el('p', { class: 'small pad' }, 'Live public certificates for your domains (from the CT logs) that c360 cannot account for: no collector finds them installed and no key collector holds their private key, or a CA you do not use issued them (expected CAs: ct.expectedIssuers in the container config). Each one is either a certificate someone got outside your process, or a place c360 has no collector for yet.'),
    grid('shadow', shadow, [
      nameCol,
      { key: 'dns', label: 'DNS names', values: c => c.dnsNames || [], cell: c => el('span', { class: 'small' }, (c.dnsNames || []).slice(0, 4).join(', ')) },
      { key: 'issuer', label: 'Issuer', values: c => c.issuerCommonName || c.issuer },
      { key: 'issued', label: 'Issued', values: c => day(c.notBefore), sort: c => c.notBefore || '' },
      { key: 'expires', label: 'Expires', values: c => day(c.notAfter), sort: c => c.notAfter || '' },
      { key: 'why', label: 'Why it is flagged', values: c => c.shadow, cell: c => el('div', { class: 'small' }, c.shadow.map(r => el('div', {}, r))) }
    ], showCert, 'No shadow certificates. Every live public certificate for your domains is installed somewhere c360 looks, or its key is known.'),
    el('h2', { class: 'pad' }, 'TLS endpoints'),
    el('p', { class: 'small pad' }, scanned
      ? `The certificate each server presented to the TLS sweep from ${scanned.host} (last run ${new Date(scanned.collectedAt).toLocaleString()}). Handshake only: no request is sent and nothing is logged in to. Targets and ports: tlsscan in the container config.`
      : 'The TLS sweep has not run yet. Add tlsscan.targets (CIDR or host, and ports) to the container config; the container runs it every hour.'),
    grid('tls', tls, [
      { key: 'target', label: 'Server', values: r => r.target, sort: r => r.target.replace(/\d+/g, n => n.padStart(5, '0')) },
      { key: 'name', label: 'Certificate', values: r => r.cert.commonName || r.cert.subject || '(no subject)' },
      { key: 'issuer', label: 'Issuer', values: r => (r.cert.selfSigned ? 'self-signed' : r.cert.issuerCommonName || r.cert.issuer) },
      { key: 'status', label: 'Status', values: r => r.cert.status, cell: r => badge(r.cert.status, `s-${r.cert.status}`) },
      { key: 'days', label: 'Days', values: r => r.cert.daysRemaining, sort: r => r.cert.daysRemaining ?? -1e9, num: true },
      { key: 'known', label: 'Also seen by', values: r => { const o = r.cert.sources.filter(x => x !== 'tlsscan'); return o.length ? o : ['only this sweep']; },
        cell: r => { const o = r.cert.sources.filter(x => x !== 'tlsscan'); return o.length ? el('span', { class: 'small' }, o.join(', ')) : badge('only this sweep', 's-Expiring'); } },
      { key: 'servers', label: 'Servers with this certificate', values: r => r.cert.allocations.filter(a => a.collector === 'tlsscan').length, num: true,
        sort: r => r.cert.allocations.filter(a => a.collector === 'tlsscan').length }
    ], r => showCert(r.cert), 'No TLS endpoints match.'));
}

function renderAllocations() {
  const shared = $('sharedOnly').checked;
  return grid('allocations', certRows(state.inv.certificates.filter(c => c.allocations.length && (!shared || c.shared))), [
    nameCol, statusCol, providerCol,
    { key: 'places', label: 'Places', values: c => c.allocations.length, sort: c => c.allocations.length, num: true,
      cell: c => el('span', {}, c.allocations.length, c.shared ? ' ' : null, c.shared ? badge('shared', 's-Expiring') : null) },
    { key: 'computer', label: 'Computer', values: c => [...new Set(c.allocations.map(a => a.host))] },
    { key: 'where', label: 'Where', values: c => c.allocations.map(a => `${a.collector} \u00B7 ${a.location || ''}`),
      cell: c => el('div', { class: 'small' }, c.allocations.map(a => el('div', {}, `${a.host} \u00B7 ${a.collector} \u00B7 ${a.location || ''}`))) }
  ], showCert, 'No installed certificates match. Allocation data comes from the windows, file, endpoint, kubernetes, azure and luna collectors.');
}

function renderHsm() {
  const all = state.inv.keys.filter(k => k.protection === 'hsm');
  const stores = [...new Set(all.map(k => k.store || 'unknown'))].sort();
  const sel = $('hsmStore'), cur = sel.value;
  sel.replaceChildren(el('option', { value: '' }, `All HSMs (${stores.length})`), ...stores.map(s => el('option', { value: s }, s)));
  sel.value = stores.includes(cur) ? cur : '';
  const keys = all.filter(k => (!sel.value || (k.store || 'unknown') === sel.value) && matches([k.label, k.store, k.algorithm].join(' ')));
  if (!all.length) return el('div', { class: 'empty' }, `No HSM keys found. Run the luna collector on ${state.hostName}.`);
  const certsOf = k => state.inv.certificates.filter(c => k.certificateIds.includes(c.id));
  // The key is always in the HSM on this page. The certificate is a separate object: it may also be stored on the
  // partition (seen by the luna collector) or live only outside it (a file, a Windows store, CT logs).
  const certWhere = c => c.observations.some(o => o.collector === 'luna') ? 'in HSM'
    : `outside HSM: ${[...new Set(c.observations.map(o => o.collector).filter(x => x !== 'luna'))].join(', ')}`;
  return grid('hsm', keys, [
    { key: 'key', label: 'Key', values: k => k.label || k.id },
    { key: 'hsm', label: 'HSM', values: k => k.store, cell: k => el('span', { class: 'small' }, k.store || '') },
    { key: 'alg', label: 'Algorithm', values: k => k.algorithm },
    { key: 'exp', label: 'Exportable', values: k => (k.extractable === null ? '?' : k.extractable ? 'yes' : 'no') },
    { key: 'certs', label: 'Certificates for this key', values: k => certsOf(k).map(c => c.commonName || c.subject), sort: k => certsOf(k).length,
      cell: k => certsOf(k).length ? el('div', {}, certsOf(k).map(c => el('div', {}, badge(c.status, `s-${c.status}`), ` ${c.commonName || c.subject} \u00B7 ${c.provider || c.issuerCommonName || ''} \u00B7 ${day(c.notAfter)}`))) : el('span', { class: 'small' }, 'none') },
    { key: 'stored', label: 'Certificate stored', values: k => certsOf(k).map(certWhere),
      cell: k => el('div', { class: 'small' }, certsOf(k).map(c => el('div', {}, certWhere(c)))) }
  ], showKey, 'No HSM keys match.');
}

const STAGE_CLASS = { 'Not in inventory': 'g-info', 'Waiting for revocation': 'g-warn', 'Revoked at CA': 'g-info', Proven: 'g-ok' };
function revocationTiles() {
  const by = state.inv.summary.revocations || {}, sn = state.inv.collectors.find(c => c.collector === 'servicenow');
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  $('tiles').replaceChildren(
    t(sn ? sn.requests ?? 0 : '\u2013', sn ? 'ServiceNow revocation requests' : 'ServiceNow not read yet'),
    t(by['Waiting for revocation'] || 0, 'Waiting for the CA to revoke', by['Waiting for revocation'] ? 'warn' : ''),
    t(by['Revoked at CA'] || 0, 'Revoked at the CA, proof not run yet', by['Revoked at CA'] ? 'info' : ''),
    t(by.Proven || 0, 'Proven revoked', by.Proven ? 'ok' : ''),
    t(by['Not in inventory'] || 0, 'Serial not found in c360', by['Not in inventory'] ? 'info' : ''),
    t((state.inv.revocations || []).filter(r => r.blastRadius?.shared || r.blastRadius?.computers.length).length, 'Requests for a certificate still installed somewhere', 'warn'));
}
function prove(r, btn) {
  return withBusy(btn, 'Checking CRL and OCSP…', async () => {
    const res = await fetch(`/api/revocations/${r.sysId}/prove`, { method: 'POST', headers: { 'X-C360-Request': '1' } });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(j.error || `HTTP ${res.status}`);
    await load();
  });
}
function renderRevocations() {
  const rows = (state.inv.revocations || []).filter(r => matches([r.number, r.serialNumber, r.ca, r.shortDescription, r.certificate?.name].join(' ')));
  const sn = state.inv.collectors.find(c => c.collector === 'servicenow');
  const byId = new Map(state.inv.certificates.map(c => [c.id, c]));
  return el('div', {},
    sn ? el('p', { class: 'small pad' }, `"Certificate Revocation" requests from ServiceNow, read by ${sn.host} ${new Date(sn.collectedAt).toLocaleString()}.`) : null,
    sn ? null : el('div', { class: 'empty' }, `No ServiceNow data yet. The scheduled task "c360 windows collector" on ${state.hostName} reads it hourly with the 'servicenow' login from that PC's SecretManagement vault.`),
    sn?.errors.length ? el('div', { class: 'empty' }, `ServiceNow collector problem: ${sn.errors.join(' | ')}`) : null,
    grid('revocations', rows, [
      { key: 'ticket', label: 'Ticket', values: r => r.number || r.sysId, cell: r => r.link ? el('a', { href: r.link, target: '_blank', rel: 'noopener', onclick: e => e.stopPropagation() }, r.number || 'open') : (r.number || '') },
      { key: 'opened', label: 'Opened', values: r => day(r.openedAt), sort: r => r.openedAt || '' },
      { key: 'stage', label: 'Stage', values: r => r.stage, sort: r => ['Waiting for revocation', 'Revoked at CA', 'Not in inventory', 'Proven'].indexOf(r.stage), cell: r => el('span', {}, badge(r.stage, STAGE_CLASS[r.stage]), r.ambiguous ? el('div', { class: 'small' }, 'serial matches 2+ certificates') : null) },
      { key: 'serial', label: 'Serial', values: r => r.serialNumber, cell: r => el('span', { class: 'small' }, r.serialNumber) },
      { key: 'ca', label: 'CA', values: r => r.ca },
      { key: 'reason', label: 'Reason', values: r => r.reasonCode },
      { key: 'cert', label: 'Certificate', values: r => r.certificate?.name || 'not found', cell: r => r.certificate ? el('span', {}, r.certificate.name, el('div', { class: 'small' }, `${r.certificate.issuer || ''} \u00B7 expires ${day(r.certificate.expires)}`)) : el('span', { class: 'small' }, 'not found') },
      { key: 'blast', label: 'Installed on', values: r => (r.blastRadius?.computers.length ? r.blastRadius.computers : ['nowhere c360 looks']),
        cell: r => !r.blastRadius ? '' : el('div', { class: 'small' }, r.blastRadius.computers.length ? r.blastRadius.computers.join(', ') : 'nowhere c360 looks', r.blastRadius.shared ? el('div', {}, badge('shared', 's-Expiring')) : null,
          r.blastRadius.otherCertificatesOnSameKey.length ? el('div', {}, `same key: ${r.blastRadius.otherCertificatesOnSameKey.map(o => o.name).join(', ')}`) : null) },
      { key: 'proof', label: 'Proof', values: r => r.proofBasis || 'n/a', cell: r => el('div', { class: 'small' }, r.proofBasis || '',
          r.proof ? el('div', {}, `CRL: ${r.proof.crlListed ? 'listed' : 'not listed'} \u00B7 OCSP: ${r.proof.ocspRevoked ? 'revoked' : r.proof.ocspStatus || 'no answer'} \u00B7 ${new Date(r.proof.ranAt).toLocaleString()}`) : null,
          r.certificate?.hasDer && r.stage !== 'Not in inventory' ? el('div', {}, el('button', { type: 'button', onclick: e => { e.stopPropagation(); prove(r, e.currentTarget); } }, r.proof ? 'Prove again' : 'Prove (CRL + OCSP)')) : null) },
      { key: 'evidence', label: 'Evidence', values: r => (r.evidence ? 'yes' : 'no'), cell: r => r.evidence ? el('span', { onclick: e => e.stopPropagation() }, copyButton(r.evidence)) : '' }
    ], r => { const c = byId.get(r.certificateId); if (c) showCert(c); }, 'No revocation requests match.'));
}

// ---- Renewals: CSR relay to a target computer (key made in its TPM; c360 never makes keys or contacts a CA) ----
const serverUrl = () => state.serverUrl || location.origin;
// Where the target computer finds Request-C360Renewal.ps1: renewal.agentScript in the container config (for example a
// shared folder every computer sees); default: a copy next to the shell (copy tools\\Request-C360Renewal.ps1 there).
const agentScript = () => `"${state.agentScript || '.\\Request-C360Renewal.ps1'}"`;
const targetCommand = (id, token) => `powershell -ExecutionPolicy Bypass -File ${agentScript()} -Server ${serverUrl()} -Id ${id} -Token ${token}`;
const agentInstallCommand = () => `powershell -ExecutionPolicy Bypass -File ${agentScript()} -Install -Server ${serverUrl()}`;
const agentFor = target => (state.agents || []).find(a => a.computer === String(target || '').toUpperCase());
const cmdBox = (label, cmd) => el('div', { class: 'cmd' }, el('div', { class: 'lbl' }, el('span', {}, label), copyButton(cmd)), el('pre', {}, cmd));
// What moves a renewal on its computer: the trusted agent (scheduled task) and Defender Live Response to run it now.
function agentNext(r) {
  const a = agentFor(r.target);
  if (r.keyStore === 'user') return el('div', { class: 'small' }, 'User-store renewals run in the person\'s own session, so the agent skips them: run the command shown when it was created.');
  if (!a) return el('div', { class: 'small' }, `No renewal agent on ${r.target} yet. Install it through Defender (on the Docker host) or by hand on ${r.target} (elevated), then press Trust below:`,
    cmdBox('Defender Live Response', r.defender.install), cmdBox(`${r.target}, by hand`, agentInstallCommand()));
  if (a.status !== 'Trusted') return el('div', { class: 'small' }, `The agent on ${r.target} is waiting for you to press Trust under Renewal agents below.`);
  return el('div', { class: 'small' }, `The agent on ${r.target} picks this up within 10 minutes (last seen ${a.lastSeen ? new Date(a.lastSeen).toLocaleString() : 'never'}). To run it now, through Defender Live Response, on the Docker host:`, cmdBox('Run now', r.defender.runNow));
}
const lastDispatch = r => { const d = (r.dispatch || []).at(-1); return d ? el('div', { class: 'small' }, `Last push: ${d.via} ${d.status} ${new Date(d.at).toLocaleString()}${d.detail ? ` \u00B7 ${d.detail}` : ''}`) : null; };
const AGENT_BUSY = { trust: 'Trusting…', remove: 'Removing…' };
function agentAction(computer, verb, btn) {
  return withBusy(btn, AGENT_BUSY[verb] || 'Working…', async () => {
    const res = await fetch(`/api/agents/${encodeURIComponent(computer)}/${verb}`, { method: 'POST', headers: { 'X-C360-Request': '1' } });
    if (!res.ok) { const j = await res.json().catch(() => ({})); throw new Error(j.error || `HTTP ${res.status}`); }
    try { state.agents = (await (await fetch('/api/agents')).json()).agents || []; } catch { /* keep */ }
    render();
  });
}
function renderAgents() {
  const rows = state.agents || [];
  return el('div', {}, el('h3', { class: 'pad' }, 'Renewal agents'),
    el('p', { class: 'small pad' }, 'A scheduled task on each computer (Request-C360Renewal.ps1 -Install) asks c360 every 10 minutes for renewals meant for it, makes the TPM key, sends the CSR, installs the issued certificate and reports back. A new or reinstalled agent opens nothing until you press Trust, and a trusted agent can only act on renewals for its own computer. Install it by hand on the computer or through Defender Live Response:'),
    cmdBox('On the computer, elevated', agentInstallCommand()),
    grid('agents', rows, [
      { key: 'computer', label: 'Computer', values: a => a.computer },
      { key: 'status', label: 'Status', values: a => a.status, cell: a => badge(a.status, a.status === 'Trusted' ? 'g-ok' : 'g-warn') },
      { key: 'seen', label: 'Last seen', values: a => day(a.lastSeen), sort: a => a.lastSeen || '', cell: a => el('span', { class: 'small' }, a.lastSeen ? new Date(a.lastSeen).toLocaleString() : '') },
      { key: 'registered', label: 'Registered', values: a => day(a.registeredAt), sort: a => a.registeredAt || '', cell: a => el('span', { class: 'small' }, `${new Date(a.registeredAt).toLocaleString()}${a.replacedKey ? ' (new key: reinstalled?)' : ''}${a.version ? ` \u00B7 v${a.version}` : ''}`) },
      { key: 'act', label: 'Action', values: a => a.status, cell: a => el('div', {},
          a.status === 'Trusted' ? null : el('button', { type: 'button', onclick: e => { e.stopPropagation(); agentAction(a.computer, 'trust', e.currentTarget); } }, 'Trust'), ' ',
          el('button', { type: 'button', onclick: e => { e.stopPropagation(); agentAction(a.computer, 'remove', e.currentTarget); } }, 'Remove'),
          ...tip('Trust or remove', 'Trust only an agent you just installed yourself on that computer. Remove stops its key at once; reinstalling registers a new one.')) }
    ], () => {}, 'No renewal agents yet.'));
}
function renewForm(c) {
  const hosts = [...new Set(c.allocations.map(a => a.host).filter(h => /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(h || '')))];   // computer names, not IPs
  const input = el('input', { type: 'text', value: hosts[0] || '', placeholder: 'computer name', 'aria-label': 'Target computer', size: '16' });
  const store = el('select', { 'aria-label': 'Key store' }, el('option', { value: 'machine' }, 'machine store'), el('option', { value: 'user' }, 'user store'));
  const out = el('div', {});
  // After a renewal is created the button stays off: one press, one renewal.
  const btn = el('button', { type: 'button', onclick: () => withBusy(btn, 'Creating renewal…', async () => {
    out.replaceChildren();
    const res = await fetch('/api/renewals', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-C360-Request': '1' }, body: JSON.stringify({ certificateId: c.id, target: input.value.trim(), keyStore: store.value }) });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(j.error || `HTTP ${res.status}`);
    const cmd = targetCommand(j.renewal.id, j.token);
    out.replaceChildren(agentNext(j.renewal),
      el('p', { class: 'small' }, `Or by hand: renewal ${j.renewal.id}, run this on ${j.renewal.target}${store.value === 'machine' ? ' in an elevated PowerShell window' : ''}. The token is shown only now; it works only for this renewal.`),
      cmdBox(j.renewal.target, cmd));
    const r = await (await fetch('/api/renewals')).json(); state.renewals = r.renewals || [];
    return true;
  }).then(created => { if (created) { btn.disabled = true; btn.textContent = 'Renewal created'; } }) }, 'Renew');
  return el('div', { class: 'renew' }, el('h3', {}, 'Renew to a computer'),
    el('p', { class: 'small' }, 'The target computer makes a new private key in its own TPM and sends c360 a CSR; you submit the CSR to the CA; the computer installs the result. c360 never sees a private key.'),
    el('div', {}, input, ' ', store, ' ', btn), out);
}
const RENEW_CLASS = { 'Waiting for CSR': 'g-info', 'Waiting for issuance': 'g-warn', Issued: 'g-info', Installed: 'g-ok', Cancelled: 's-Revoked' };
function renewalTiles() {
  const rs = state.renewals || [], n = s => rs.filter(r => r.stage === s).length;
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  $('tiles').replaceChildren(t(rs.length, 'Renewals'), t(n('Waiting for CSR'), 'Waiting for the computer to send its CSR', n('Waiting for CSR') ? 'info' : ''),
    t(n('Waiting for issuance'), 'Waiting for you to submit the CSR to the CA', n('Waiting for issuance') ? 'warn' : ''),
    t(n('Issued'), 'Issued, waiting for the computer to install it', n('Issued') ? 'info' : ''), t(n('Installed'), 'Installed (loop closed)', n('Installed') ? 'ok' : ''));
}
function renderRenewals() {
  const rows = (state.renewals || []).filter(r => matches([r.id, r.target, r.renews.commonName, r.stage].join(' ')));
  const byId = new Map(state.inv.certificates.map(c => [c.id, c]));
  const next = r => r.stage === 'Waiting for CSR' ? el('div', {}, agentNext(r), el('div', { class: 'small' }, `Or run the command shown when it was created on ${r.target}.`))
    : r.stage === 'Waiting for issuance' ? el('div', { class: 'small' }, `Submit the CSR to the CA, on ${state.hostName} (pick one):`, ...r.submit.map(s => el('div', { class: 'cmd' }, el('div', { class: 'lbl' }, el('span', {}, s.provider + (s.ready ? '' : ' (set renewal.adcs in the container config first)')), copyButton(s.cmd)), el('pre', {}, s.cmd))))
    : r.stage === 'Issued' ? el('div', {}, el('div', { class: 'small' }, `Issued (expires ${day(r.issued.notAfter)}).`), agentNext(r))
    : r.stage === 'Cancelled' ? el('span', { class: 'small' }, `Cancelled ${new Date(r.cancelled.at).toLocaleString()}; its token no longer works.`)
    : el('span', { class: 'small' }, `Installed ${new Date(r.installed.at).toLocaleString()} in ${r.installed.store}, key: ${r.installed.provider}${r.installed.hasPrivateKey ? '' : ' (no private key reported!)'}`);
  return el('div', {},
    grid('renewals', rows, [
      { key: 'created', label: 'Created', values: r => day(r.createdAt), sort: r => r.createdAt },
      { key: 'stage', label: 'Stage', values: r => r.stage, sort: r => RENEWAL_ORDER.indexOf(r.stage), cell: r => el('span', {}, badge(r.stage, RENEW_CLASS[r.stage]), r.problem ? el('div', { class: 'small' }, r.problem) : null) },
      { key: 'name', label: 'Certificate', values: r => r.renews.commonName || r.renews.subject, cell: r => el('span', {}, r.renews.commonName || r.renews.subject, el('div', { class: 'small' }, `old: ${r.renews.issuer || ''} \u00B7 expires ${day(r.renews.notAfter)}`)) },
      { key: 'target', label: 'Computer', values: r => r.target },
      { key: 'key', label: 'New key', values: r => r.csr?.keyAlgorithm || '', cell: r => el('span', { class: 'small' }, r.csr ? `${r.csr.keyAlgorithm}, TPM, ${r.keyStore} store` : `${r.keyStore} store`) },
      { key: 'next', label: 'Next step', values: r => r.stage, cell: r => el('div', {}, next(r), lastDispatch(r),
          ['Installed', 'Cancelled'].includes(r.stage) ? null : el('div', {}, el('button', { type: 'button', onclick: e => {
            e.stopPropagation();
            withBusy(e.currentTarget, 'Cancelling…', async () => {
              const res = await fetch(`/api/renewals/${r.id}/cancel`, { method: 'POST', headers: { 'X-C360-Request': '1' } });
              if (!res.ok) { const k = await res.json().catch(() => ({})); throw new Error(k.error || `HTTP ${res.status}`); }
              const j = await (await fetch('/api/renewals')).json(); state.renewals = j.renewals || []; render();
            });
          } }, 'Cancel renewal'), ...tip('Cancel renewal', 'Stops this renewal; its token stops working.'))) }
    ], r => { const c = byId.get(r.renews.certificateId); if (c) showCert(c); }, 'No renewals yet. Open a certificate and press Renew.'),
    renderAgents());
}
// ---- Secrets: every secret c360 can see, by name and location, with how to rotate it (never a value) ----
// Sources: secrets (host vaults + secret files), keyvault (Azure Key Vault names), entra (Entra app credentials),
// awscloud (AWS Secrets Manager + KMS names), gcpcloud (Google Secret Manager names).
const SECRET_STATUS = { expired: ['Expired', 's-Expired'], expiring: ['Expiring', 's-Expiring'], ok: ['Valid', 's-Valid'], unknown: ['No expiry date', ''] };
const secretBadge = r => badge(SECRET_STATUS[r.status][0], SECRET_STATUS[r.status][1]);
const ageText = r => (r.ageDays === null || r.ageDays === undefined ? 'not recorded' : `${day(r.updatedAt || r.createdAt)} (${r.ageDays} days ago)`);
function secretsTiles() {
  const s = state.inv.summary.secrets || { total: 0, expired: 0, expiring: 0, ok: 0, unknown: 0, stale: 0, places: 0, byKind: {} };
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  const k = s.byKind || {};
  $('tiles').replaceChildren(
    t(s.total, 'Secrets found'),
    t(s.expired, 'Expired', s.expired ? 'bad' : ''),
    t(s.expiring, 'Expiring in 30 days', s.expiring ? 'warn' : ''),
    t(s.unknown, 'No expiry date (rotate by age)', ''),
    t(s.stale, 'Not changed in a year or more', s.stale ? 'warn' : ''),
    t((k['vault-secret'] || 0) + (k['secret-file'] || 0), 'On computers (vaults, files)'),
    t((k['keyvault-secret'] || 0) + (k['keyvault-key'] || 0) + (k['keyvault-certificate'] || 0), 'In Azure Key Vault'),
    t((k['app-client-secret'] || 0) + (k['app-certificate'] || 0) + (k['saml-signing-certificate'] || 0), 'Entra app credentials'),
    t((k['aws-secret'] || 0) + (k['aws-kms-key'] || 0) + (k['gcp-secret'] || 0), 'In AWS and Google Cloud'));
}
function renderSecrets() {
  const runs = ['secrets', 'keyvault', 'entra', 'awscloud', 'gcpcloud'].map(id => state.inv.collectors.filter(c => c.collector === id)).flat();
  const entra = runs.find(c => c.collector === 'entra');
  const rows = (state.inv.secrets || []).filter(r => matches([r.name, r.kindLabel, r.where, r.scope, r.location, r.app?.appId, r.thumbprint].join(' ')));
  const seen = id => { const c = runs.filter(r => r.collector === id); return c.length ? c.map(r => `${r.host} ${new Date(r.collectedAt).toLocaleString()}`).join(', ') : 'not run yet'; };
  return el('div', {},
    el('p', { class: 'small pad' }, `Last read: vaults and secret files on computers ${seen('secrets')}; Azure Key Vault ${seen('keyvault')}; Entra apps ${seen('entra')}; AWS ${seen('awscloud')}; Google Cloud ${seen('gcpcloud')}. Names, locations and dates only: no secret value is ever read, sent or shown.`),
    entra?.sample ? el('p', { class: 'small pad s-Expiring' }, 'The Entra rows are SAMPLE DATA from a fictional tenant (F360_TENANT_ID is not set).') : null,
    ...runs.filter(c => c.errors.length).map(c => el('div', { class: 'empty s-Expired' }, `${c.collector} on ${c.host}: ${c.errors.join(' | ')}`)),
    grid('secrets', rows, [
      { key: 'status', label: 'Status', values: r => SECRET_STATUS[r.status][0], cell: secretBadge },
      { key: 'expires', label: 'Expires', values: r => day(r.expiresAt), sort: r => r.expiresAt || '9', cell: r => day(r.expiresAt) || 'none' },
      { key: 'kind', label: 'Type', values: r => r.kindLabel },
      { key: 'where', label: 'Where', values: r => r.where },
      { key: 'scope', label: 'Computer or tenant', values: r => r.scope },
      { key: 'name', label: 'Name', values: r => r.name, cell: r => el('span', {}, r.name, r.sample ? el('span', { class: 'small' }, '  sample') : null) },
      { key: 'changed', label: 'Last changed', values: r => day(r.updatedAt || r.createdAt), sort: r => r.updatedAt || r.createdAt || '0', cell: r => day(r.updatedAt || r.createdAt) || 'not recorded' },
      { key: 'rotate', label: 'Rotate', values: r => (r.manageUrl ? 'Entra admin center' : 'steps'),
        cell: r => r.manageUrl ? el('a', { href: r.manageUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Entra admin center') : el('span', { class: 'small' }, 'open for steps') }
    ], showSecret, runs.length ? 'No secrets match.' : 'No secrets collected yet.'),
    el('p', { class: 'small pad' }, 'Not collected yet: secrets on other computers (each computer needs its own secrets collector), Windows Credential Manager, GitHub repository secrets, and SCIM tokens.'));
}
function showSecret(r) {
  detail(r.name, [
    ['Status', secretBadge(r)], ['Type', r.kindLabel], ['Where', r.where], ['Computer or tenant', r.scope], ['Full location', r.location],
    ['Vault module', r.module], ['Value type', r.valueType], ['Enabled', r.enabled === null || r.enabled === undefined ? null : r.enabled ? 'yes' : 'no'],
    ['Copy of', r.copyOf ? `vault secret ${r.copyOf.name}${r.copyOf.vault ? ` in vault ${r.copyOf.vault}` : ''}` : null], ['Note', r.note],
    ['Metadata keys', (r.metadataKeys || []).join(', ')],
    ['Expires', r.expiresAt ? `${day(r.expiresAt)}${r.daysLeft === null ? '' : ` (${r.daysLeft} days)`}` : 'no expiry date'],
    ['Last changed', ageText(r)], ['Created', day(r.createdAt)],
    ['App', r.app?.name], ['Application (client) ID', r.app?.appId], ['Owner', r.app?.owner], ['Protocol', (r.app?.protocol || '').toUpperCase()],
    ['Thumbprint (SHA-1)', r.thumbprint], ['Key ID', r.keyId], ['Sample data', r.sample ? 'yes, fictional' : null],
    ['How to rotate', r.rotate], ['Rotate in', r.manageUrl ? el('a', { href: r.manageUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Open in the Entra admin center') : null]
  ], [el('p', { class: 'small' }, 'c360 never reads secret values; this page shows names, locations and dates only.')]);
}

// ---- AD CS hardening: certificate templates and CAs checked against the known attack paths (ESC1-ESC16) and the
// KB5005413 NTLM relay mitigations. Read-only audit from tools/Invoke-C360AdcsAudit.ps1; c360 changes nothing on a CA.
const SEV_CLASS = { critical: 'g-bad', high: 'g-bad', medium: 'g-warn', low: 'g-info' };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const CONTROL_STATUS = { pass: ['Pass', 'g-ok'], fail: ['Fail', 'g-bad'], warn: ['Partly', 'g-warn'], na: ['Not applicable', ''], unknown: ['Not checked', ''] };
const CONTROL_ORDER = { fail: 0, warn: 1, unknown: 2, pass: 3, na: 4 };
const sevBadge = s => badge(s, SEV_CLASS[s] || '');
const controlBadge = c => badge(CONTROL_STATUS[c.status][0], CONTROL_STATUS[c.status][1]);
function adcsTiles() {
  const s = state.inv.summary.adcs;
  const t = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v), el('div', { class: 'l' }, l));
  if (!s) { $('tiles').replaceChildren(t('none', 'AD CS audit run yet')); return; }
  $('tiles').replaceChildren(
    t(s.critical, 'Critical findings', s.critical ? 'bad' : 'ok'),
    t(s.high, 'High', s.high ? 'bad' : ''),
    t(s.medium + s.low, 'Medium and low', s.medium ? 'warn' : ''),
    t(`${s.riskyTemplates} of ${s.published}`, 'Published templates with an attack path', s.riskyTemplates ? 'bad' : 'ok'),
    t(`${s.controlsPass} of ${s.controls}`, 'Relay and CA controls passing', s.controlsFail ? 'warn' : 'ok'),
    s.forests > 1 ? t(s.cas, `CAs in ${s.forests} forests (${s.forest})`)
      : t(s.cas, `CA${s.cas === 1 ? '' : 's'} in ${s.forest || 'the forest'}${s.domains > 1 ? ` (${s.domains} domains)` : ''}`));
}
function renderAdcs() {
  const a = state.inv.adcs;
  const runs = state.inv.collectors.filter(c => c.collector === 'adcsaudit');
  const problems = runs.filter(c => c.errors.length).map(c => el('div', { class: 'empty s-Expired' }, `AD CS audit on ${c.host}${c.scope ? ` (${c.scope})` : ''}: ${c.errors.join(' | ')}`));
  if (!a) {
    return el('div', {}, ...problems, el('div', { class: 'empty' },
      el('p', {}, 'No AD CS audit has reported yet.'),
      el('p', {}, 'Add the CA on the ', linkButton('AD CS targets', () => go('adcstargets')), ' page; it is audited within 15 minutes. Or run the audit now on ', state.hostName, ' (the computer that runs the c360 container and the CA VMs), in PowerShell 7 as administrator, from the c360 folder:'),
      el('p', {}, el('code', {}, 'pwsh -File .\\tools\\Invoke-C360AdcsAudit.ps1'), ' ', copyButton('pwsh -File .\\tools\\Invoke-C360AdcsAudit.ps1')),
      el('p', { class: 'small' }, 'It reads the certificate templates and CA settings (read-only) and writes adcsaudit-<computer>.json into the inbox. Add -Install to run it every day.')));
  }
  const s = a.summary;
  const q = r => matches(r);
  const findings = a.findings.filter(f => q([f.forest, f.esc, f.object, f.displayName, f.title, f.principals, f.detail].join(' ')));
  const controls = a.controls.filter(c => q([c.forest, c.ca, c.title, c.detail, c.control].join(' ')));
  const templates = a.templates.filter(t => q([t.forest, t.name, t.displayName, ...t.esc, ...t.enroll.map(p => p.label)].join(' ')));
  const yn = v => (v ? 'yes' : 'no');
  const many = (a.forests || []).length > 1;
  const caList = cas => cas.map(c => `${c.name}${c.local ? '' : ' (AD settings only)'}`).join(', ') || 'no CA found';
  const forestCol = many ? [{ key: 'forest', label: 'Forest', values: r => r.forest }] : [];
  const evidence = [el('a', { href: '/api/adcs/evidence.json', download: '' }, 'Download SOC 2 evidence (JSON with SHA-256)'), ' · ', el('a', { href: '/api/adcs/evidence.csv', download: '' }, 'CSV')];
  const header = many
    ? el('div', { class: 'small pad' }, el('p', {}, `${new Set(a.forests.map(f => f.name)).size} forest(s), ${a.forests.length} CA servers audited. Read-only: nothing on any CA was changed. `, ...evidence),
      ...a.forests.map(f => el('p', {}, `Forest ${f.name}: last audit ${new Date(f.collectedAt).toLocaleString()} by ${f.host}${f.collectedFrom ? ` (read on ${f.collectedFrom})` : ''}. CAs: ${caList(a.cas.filter(c => c.forest === f.name))}.`)))
    : el('p', { class: 'small pad' }, `Last audit: ${new Date(s.collectedAt).toLocaleString()} by ${s.host}${a.collectedFrom ? ` (read on ${a.collectedFrom})` : ''}. Forest ${s.forest || 'unknown'}: ${caList(a.cas)}. Read-only: nothing on the CA was changed. `, ...evidence);
  return el('div', {},
    header,
    ...problems,
    el('h2', { class: 'pad' }, 'Findings'),
    grid('adcs-findings', findings, [
      { key: 'sev', label: 'Severity', values: f => f.severity, sort: f => SEV_ORDER[f.severity], cell: f => sevBadge(f.severity) },
      { key: 'esc', label: 'Attack path', values: f => f.esc, sort: f => f.esc.replace(/\d+/, d => d.padStart(2, '0')) },
      ...forestCol,
      { key: 'object', label: 'Template or CA', values: f => f.displayName || f.object },
      { key: 'title', label: 'What is wrong', values: f => f.title },
      { key: 'who', label: 'Who can use it', values: f => f.principals || '' },
      { key: 'pub', label: 'Live', values: f => (f.published ? 'yes' : 'no, not published') }
    ], showAdcsFinding, s.findings ? 'No findings match.' : 'No attack paths found. Keep the audit running: a template change can open one.'),
    ...locksmithSection(a, q, forestCol),
    el('h2', { class: 'pad' }, 'NTLM relay mitigations (KB5005413) and CA settings'),
    grid('adcs-controls', controls, [
      { key: 'status', label: 'Status', values: c => CONTROL_STATUS[c.status][0], sort: c => CONTROL_ORDER[c.status], cell: controlBadge },
      ...forestCol,
      { key: 'ca', label: 'CA', values: c => c.ca },
      { key: 'check', label: 'Check', values: c => c.title },
      { key: 'detail', label: 'Found', values: c => c.detail, cell: c => el('span', { class: 'small' }, c.detail) }
    ], showAdcsControl, 'No controls match.'),
    el('h2', { class: 'pad' }, 'Certificate templates'),
    grid('adcs-templates', templates, [
      { key: 'name', label: 'Template', values: t => t.displayName },
      ...forestCol,
      { key: 'esc', label: 'Attack paths', values: t => (t.esc.length ? t.esc : ['none']), cell: t => (t.esc.length ? el('span', {}, t.esc.map(e => badge(e, t.published ? 'g-bad' : 'g-info'))) : el('span', { class: 'small' }, 'none')) },
      { key: 'cas', label: 'Published on', values: t => (t.cas.length ? t.cas : ['not published']) },
      { key: 'auth', label: 'Can log on', values: t => yn(t.clientAuth) },
      { key: 'subject', label: 'Requester names subject', values: t => yn(t.suppliesSubject) },
      { key: 'approval', label: 'Approval or signature', values: t => (t.approval ? 'manager approval' : t.signatures ? 'signature' : 'none') },
      { key: 'enroll', label: 'Enroll', values: t => (t.enroll.length ? t.enroll.map(p => p.label) : ['admins only']), cell: t => el('span', { class: 'small' }, t.enroll.map(p => p.label).join(', ') || 'admins only') }
    ], showAdcsTemplate, 'No templates match.'),
    el('p', { class: 'small pad' }, 'Not checked from here: domain controller certificate mapping (StrongCertificateBindingEnforcement, ESC9/ESC10), LDAP signing and channel binding, and the registry and IIS settings of CAs the audit does not run on (only their Active Directory objects are read). To audit another CA or forest, add it on the AD CS targets page.'));
}
// Locksmith cross-check: Locksmith (free, third party) runs in Mode 2 inside the CA after the c360 audit; each row says
// whether both tools agree on an attack path. c360 never runs Locksmith's fix mode.
const LSM_STATUS = { agree: ['Both agree', 'g-ok'], 'locksmith-only': ['Locksmith only', 'g-warn'], 'c360-only': ['c360 only', 'g-info'], 'not-compared': ['One tool checks this', ''] };
const LSM_ORDER = { 'locksmith-only': 0, 'c360-only': 1, agree: 2, 'not-compared': 3 };
function locksmithSection(a, q, forestCol) {
  const runs = a.locksmith || [];
  const head = el('h2', { class: 'pad' }, 'Locksmith cross-check');
  if (!runs.length) return [head, el('p', { class: 'small pad' }, 'No Locksmith result in the last audit. The next audit runs it once the AD CS audit script on ', state.hostName, ' has Locksmith: ', el('code', {}, 'pwsh -File .\\tools\\Invoke-C360AdcsAudit.ps1 -GetLocksmith'), ' ', copyButton('pwsh -File .\\tools\\Invoke-C360AdcsAudit.ps1 -GetLocksmith'))];
  const lines = runs.map(r => el('p', { class: r.ran ? 'small pad' : 'small pad s-Expiring' },
    `${r.ca || r.forest || 'CA'}: `, r.ran
      ? `Locksmith ${r.version || ''}${r.commit ? ` (commit ${r.commit})` : ''} ran in Mode 2 (read-only) on ${r.computer || 'the CA'}. ${r.summary.locksmithIssues} Locksmith issue(s): ${r.summary.agree} agree with c360, ${r.summary.locksmithOnly} Locksmith only, ${r.summary.c360Only} c360 only.`
      : (r.reason || 'Locksmith did not run.')));
  const rows = runs.flatMap(r => r.rows.map(x => ({ ...x, forest: r.forest, ca: r.ca })))
    .filter(r => q([r.forest, r.status, r.esc, r.object, r.locksmith, r.c360].join(' ')));
  if (!runs.some(r => r.ran)) return [head, ...lines];
  return [head, ...lines,
    grid('adcs-locksmith', rows, [
      { key: 'status', label: 'Agreement', values: r => LSM_STATUS[r.status][0], sort: r => LSM_ORDER[r.status], cell: r => badge(LSM_STATUS[r.status][0], LSM_STATUS[r.status][1]) },
      { key: 'esc', label: 'Attack path', values: r => r.esc, sort: r => r.esc.replace(/\d+/, d => d.padStart(2, '0')) },
      ...forestCol,
      { key: 'object', label: 'Template or CA', values: r => r.object || '' },
      { key: 'ls', label: 'Locksmith says', values: r => r.locksmith || '', cell: r => el('span', { class: 'small' }, r.locksmith || '–') },
      { key: 'risk', label: 'Locksmith risk', values: r => r.risk || '' },
      { key: 'c360', label: 'c360 says', values: r => r.c360 || '', cell: r => el('span', { class: 'small' }, r.c360 || '–') }
    ], showLocksmithRow, 'No cross-check rows match.')];
}
function showLocksmithRow(r) {
  const hint = { agree: 'Both tools report this attack path on this object.', 'locksmith-only': 'Locksmith reports this and c360 does not. Check the object: Locksmith may check something c360 does not (for example ESC17), or match more broadly.',
    'c360-only': 'c360 reports this and Locksmith does not. Open the c360 finding for the evidence.', 'not-compared': 'Only one of the two tools checks this, so there is nothing to compare.' }[r.status];
  detail(`${r.esc}: ${r.object || ''}`, [['Agreement', badge(LSM_STATUS[r.status][0], LSM_STATUS[r.status][1])], ['Forest', r.forest], ['What it means', hint],
    ['Locksmith says', r.locksmith], ['Locksmith risk', r.risk], ['c360 says', r.c360],
    ['Locksmith', el('a', { href: 'https://github.com/jakehildreth/Locksmith', target: '_blank', rel: 'noopener noreferrer' }, 'github.com/jakehildreth/Locksmith')]],
  [el('p', { class: 'small' }, 'c360 runs Locksmith only in Mode 2 (find and list). It never runs Locksmith\'s fix mode.')]);
}
function showAdcsFinding(f) {
  detail(`${f.esc}: ${f.title}`, [
    ['Severity', sevBadge(f.severity)], ['Forest', f.forest], [f.objectType === 'template' ? 'Template' : 'Object', f.displayName ? `${f.displayName} (${f.object})` : f.object],
    ['Published on', f.objectType === 'template' ? (f.cas.length ? f.cas.join(', ') : 'not published') : null], ['Who can use it', f.principals],
    ['What c360 found', f.detail], ['How to fix', f.fix], ['MITRE ATT&CK', f.mitre],
    ['Reference', f.reference ? el('a', { href: f.reference, target: '_blank', rel: 'noopener noreferrer' }, f.reference) : null]
  ], [el('p', { class: 'small' }, 'c360 only reports. Make the change in your normal change process, then run the audit again to confirm the finding is gone.')]);
}
function showAdcsControl(c) {
  detail(c.title, [['Status', controlBadge(c)], ['Forest', c.forest], ['CA', c.ca], ['Found', c.detail], ['How to fix', c.fix],
    ['Reference', c.reference ? el('a', { href: c.reference, target: '_blank', rel: 'noopener noreferrer' }, c.reference) : null]]);
}
function showAdcsTemplate(t) {
  const fs = state.inv.adcs.findings.filter(f => f.objectType === 'template' && f.object === t.name && f.forest === t.forest);
  detail(t.displayName, [['Name', t.name], ['Forest', t.forest], ['Schema version', t.schemaVersion], ['Published on', t.cas.join(', ') || 'not published'],
    ['EKUs', t.ekus.join(', ') || 'none (any purpose)'], ['Can log on to AD', t.clientAuth ? 'yes' : 'no'], ['Requester names the subject', t.suppliesSubject ? 'yes' : 'no'],
    ['Manager approval', t.approval ? 'yes' : 'no'], ['Authorized signatures', t.signatures ? 'yes' : 'no'], ['Private key exportable', t.exportable ? 'yes' : 'no'],
    ['Enroll', t.enroll.map(p => `${p.label}${p.cls === 'broad' ? ' (everyone in it)' : ''}`).join(', ') || 'admins only'],
    ['Can edit (non-admins)', t.write.map(p => `${p.label} (${p.rights.join(', ')})`).join('; ') || 'nobody'],
    ['Findings', fs.length ? el('div', {}, fs.map(f => el('div', {}, linkButton(`${f.esc}: ${f.title}`, () => showAdcsFinding(f))))) : 'none']]);
}

// ---- AD CS audit reporting: issued certificates review, CA hierarchy and health, findings tracker + SOC 2 report, targets ----
// All read-only against the CAs. Data: state.inv.adcs (review, health), /api/adcs/tracker and /api/adcs/targets.
const HEALTH_STATUS = { fail: ['Fail', 'g-bad'], warn: ['Warn', 'g-warn'], pass: ['Pass', 'g-ok'], info: ['Note', ''] };
const HEALTH_ORDER = { fail: 0, warn: 1, info: 2, pass: 3 };
const healthBadge = s => badge(HEALTH_STATUS[s][0], HEALTH_STATUS[s][1]);
const TRACK_CLASS = { Open: 'g-bad', 'In progress': 'g-warn', 'Risk accepted': 'g-info', Fixed: 'g-ok' };
const TRACK_ORDER = { Open: 0, 'In progress': 1, 'Risk accepted': 2, Fixed: 3 };
const tile = (v, l, cls = '') => el('div', { class: `tile ${cls}` }, el('div', { class: 'n' }, v ?? '–'), el('div', { class: 'l' }, l));
const noAdcs = () => el('div', { class: 'empty' }, el('p', {}, 'No AD CS audit has reported yet.'),
  el('p', {}, 'Add the CA on the AD CS targets page, or wait for the next run.'), el('p', {}, linkButton('Open AD CS targets', () => go('adcstargets'))));
const adcsMany = () => (state.inv.adcs?.forests || []).length > 1;
async function loadAdcsExtras() {
  try { state.tracker = await (await fetch('/api/adcs/tracker')).json(); } catch { state.tracker = null; }
  try { state.targets = await (await fetch('/api/adcs/targets')).json(); } catch { state.targets = null; }
}

// ---- Item 1: issued certificates review ----
function adcsIssuedTiles() {
  const s = state.inv.adcs?.summary?.review;
  if (!s) { $('tiles').replaceChildren(tile('none', 'Issued certificates reviewed yet')); return; }
  $('tiles').replaceChildren(tile(s.certificates, `Certificates reviewed on ${s.cas} CA${s.cas === 1 ? '' : 's'}`), tile(s.valid, 'Still valid'), tile(s.logon, 'Valid and can log on to AD'),
    tile(s.flagged, 'Valid and flagged', s.flagged ? 'warn' : 'ok'), tile(s.critical, 'Critical findings', s.critical ? 'bad' : 'ok'), tile(s.high, 'High findings', s.high ? 'bad' : ''));
}
function renderAdcsIssued() {
  const a = state.inv.adcs;
  if (!a?.review) return noAdcs();
  const rv = a.review, many = adcsMany();
  const forestCol = many ? [{ key: 'forest', label: 'Forest', values: r => r.forest }] : [];
  const findings = rv.findings.filter(f => matches([f.forest, f.title, f.object, f.principals, f.detail].join(' ')));
  const rows = rv.rows.filter(r => (state.issuedAll || r.flags.length) && matches([r.forest, r.ca, r.id, r.requester, r.caller, r.template, r.subject, ...r.sans, ...r.flags.map(f => f.label)].join(' ')));
  const toggle = el('button', { type: 'button', onclick: () => { state.issuedAll = !state.issuedAll; render(); } }, state.issuedAll ? 'Show flagged only' : `Show all ${rv.rows.length} certificates`);
  return el('div', {},
    el('div', { class: 'small pad' }, ...rv.perCa.map(p => el('p', {}, `${p.ca} (${p.forest}): ${p.certificates} issued certificates that are valid or expired in the last ${p.days} days, read ${new Date(p.collectedAt).toLocaleString()}${p.truncated ? ' (cut at the row limit: raise -IssuedMax)' : ''}.`)),
      rv.missing.length ? el('p', {}, `No CA database read for: ${rv.missing.join(', ')} (the audit could read Active Directory there, not the CA itself).`) : null,
      el('p', {}, 'Read-only view of each CA database. Revoking a certificate stays a change you make on the CA with approval.')),
    el('h2', { class: 'pad' }, 'Findings'),
    grid('adcs-issued-findings', findings, [
      { key: 'sev', label: 'Severity', values: f => f.severity, sort: f => SEV_ORDER[f.severity], cell: f => sevBadge(f.severity) },
      ...forestCol,
      { key: 'title', label: 'What was issued', values: f => f.title },
      { key: 'object', label: 'Certificate or template', values: f => f.object },
      { key: 'who', label: 'Requester', values: f => f.principals || '' },
      { key: 'n', label: 'Certificates', values: f => String((f.requests || []).length), sort: f => (f.requests || []).length, num: true }
    ], f => detail(f.title, [['Severity', sevBadge(f.severity)], ['Forest', f.forest], ['CA', f.ca], ['What c360 found', f.detail], ['Requests', (f.requests || []).join(', ')], ['How to respond', f.fix], ['MITRE ATT&CK', f.mitre],
      ['Reference', f.reference ? el('a', { href: f.reference, target: '_blank', rel: 'noopener noreferrer' }, f.reference) : null]]), 'Nothing flagged among the valid certificates.'),
    el('h2', { class: 'pad' }, state.issuedAll ? 'All reviewed certificates' : 'Flagged certificates', ' ', toggle),
    grid('adcs-issued', rows, [
      { key: 'sev', label: 'Severity', values: r => r.severity || 'none', sort: r => (r.severity ? SEV_ORDER[r.severity] : 9), cell: r => (r.severity ? sevBadge(r.severity) : el('span', { class: 'small' }, 'none')) },
      { key: 'id', label: 'Request', values: r => String(r.id), sort: r => r.id, num: true },
      ...forestCol,
      { key: 'ca', label: 'CA', values: r => r.ca },
      { key: 'req', label: 'Requester', values: r => r.requester || '' },
      { key: 'tpl', label: 'Template', values: r => r.template },
      { key: 'name', label: 'Subject and SAN', values: r => [r.subjectCn, ...r.sans].filter(Boolean).join('; '), cell: r => el('span', { class: 'small' }, [r.subjectCn, ...r.sans].filter(Boolean).join('; ')) },
      { key: 'auth', label: 'Can log on', values: r => (r.auth ? 'yes' : 'no') },
      { key: 'exp', label: 'Expires', values: r => day(r.notAfter), sort: r => r.notAfter || '', cell: r => el('span', { class: r.valid ? '' : 'small' }, `${day(r.notAfter)}${r.valid ? '' : ' (expired)'}`) },
      { key: 'why', label: 'Why flagged', values: r => (r.flags.length ? r.flags.map(f => f.label) : ['not flagged']), cell: r => el('span', { class: 'small' }, r.flags.map(f => f.label).join('; ') || 'not flagged') }
    ], showIssuedRow, state.issuedAll ? 'No certificates in the review window.' : 'No flagged certificates. Use the button above to see every reviewed certificate.'));
}
function showIssuedRow(r) {
  detail(`Request ${r.id} on ${r.ca}`, [['Severity', r.severity ? sevBadge(r.severity) : 'not flagged'], ['Forest', r.forest], ['Requester', r.requester], ['Submitted by', r.caller !== r.requester ? r.caller : null],
    ['Template', r.template], ['Subject', r.subject], ['SAN', r.sans.join(', ')], ['Can log on to AD', r.auth ? 'yes' : 'no'], ['SID security extension', r.sidExtension ? 'yes' : 'no'],
    ['SAN request attribute', r.sanAttribute], ['Valid', `${day(r.notBefore)} to ${day(r.notAfter)}${r.valid ? '' : ' (expired)'}`], ['Serial', r.serial], ['Thumbprint', r.thumbprint],
    ['Why flagged', r.flags.length ? el('div', {}, r.flags.map(f => el('div', {}, sevBadge(f.severity), ' ', f.label))) : 'not flagged']],
  [el('p', { class: 'small' }, 'To revoke: certsrv.msc on the CA > Issued Certificates > this request > All Tasks > Revoke Certificate, with change approval. c360 never revokes.')]);
}

// ---- Item 2: CA hierarchy and health ----
function adcsHealthTiles() {
  const s = state.inv.adcs?.summary?.health;
  if (!s) { $('tiles').replaceChildren(tile('none', 'CA health checked yet')); return; }
  $('tiles').replaceChildren(tile(s.cas, 'CA certificates in the hierarchy'), tile(s.fail, 'Failing checks', s.fail ? 'bad' : 'ok'), tile(s.warn, 'Warnings', s.warn ? 'warn' : ''),
    tile(`${s.pass} of ${s.checks}`, 'Checks passing'), tile(s.expiringSoon, 'CA certificates expiring within a year', s.expiringSoon ? 'warn' : 'ok'));
}
function hierarchyTree(nodes) {
  const kids = p => nodes.filter(n => n.parent === p);
  const tops = nodes.filter(n => !n.parent || !nodes.some(m => m.thumbprint === n.parent));
  const item = n => el('li', {},
    badge(n.role === 'root' ? (n.offline ? 'Offline root' : 'Root') : n.role === 'issuing' ? 'Issuing CA' : 'Intermediate', n.role === 'issuing' ? 'g-info' : ''), ' ',
    linkButton(n.name, () => showCaNode(n)), ' ',
    el('span', { class: 'small' }, `valid to ${day(n.notAfter)} (${n.daysLeft} days), ${n.keyAlgorithm || ''} ${n.keySize || ''}${n.inNtAuth ? ', in NTAuth' : ''}${n.inRootStore ? ', trusted root in AD' : ''}${n.current ? ', audited CA' : ''}`),
    kids(n.thumbprint).length ? el('ul', {}, kids(n.thumbprint).map(item)) : null);
  return el('ul', { class: 'ca-tree' }, tops.map(item));
}
function showCaNode(n) {
  detail(n.name, [['Role', n.role + (n.offline ? ' (offline: no enrollment service in AD)' : '')], ['Subject', n.subject], ['Issued by', n.parentName || 'itself (root)'], ['Valid', `${day(n.notBefore)} to ${day(n.notAfter)} (${n.daysLeft} days left)`],
    ['Key', `${n.keyAlgorithm || ''} ${n.keySize || ''}`], ['Signature', n.signatureAlgorithm], ['Thumbprint', n.thumbprint], ['Where seen', n.where.join(', ')],
    ['CRL addresses (CDP)', n.cdp.join(', ')], ['AIA', n.aia.map(x => `${x.method}: ${x.url}`).join(', ')]]);
}
function renderAdcsHealth() {
  const a = state.inv.adcs;
  if (!a?.health) return noAdcs();
  const many = adcsMany();
  const checks = a.health.checks.filter(c => matches([c.forest, c.ca, c.title, c.detail].join(' ')));
  return el('div', {},
    ...a.health.forests.map(f => el('div', { class: 'pad' },
      el('h2', {}, `${f.forest}${a.health.forests.filter(x => x.forest === f.forest).length > 1 && f.ca ? ` (${f.ca})` : ''}: CA hierarchy`),
      el('p', { class: 'small' }, f.ca ? `Audited CA: ${f.ca} (${f.type || 'type unknown'}). Key storage: ${f.keyProvider || 'unknown'}${f.keyStorage ? ` (${f.keyStorage})` : ''}. CRL schedule: ${f.crlSchedule || 'unknown'}.${f.maxIssuedDays ? ` Longest issued validity: ${f.maxIssuedDays} days.` : ''} Read ${new Date(f.collectedAt).toLocaleString()}.`
        : 'Only Active Directory was read in this forest (no CA registry): add the CA itself as a target to see its health.'),
      f.hierarchy.length ? hierarchyTree(f.hierarchy) : el('p', { class: 'small' }, 'No CA certificates found in Active Directory.'),
      f.roles?.some(r => r.holders.length) ? el('div', {}, el('h3', {}, `Who holds which role on ${f.ca}`),
        el('table', { class: 'nh-table' }, el('thead', {}, el('tr', {}, el('th', {}, 'Role'), el('th', {}, 'Held by'))),
          el('tbody', {}, f.roles.filter(r => r.holders.length).map(r => el('tr', {}, el('td', {}, r.label), el('td', { class: 'small' }, r.holders.join(', '))))))) : null)),
    el('h2', { class: 'pad' }, 'Health checks'),
    grid('adcs-health', checks, [
      { key: 'status', label: 'Status', values: c => HEALTH_STATUS[c.status][0], sort: c => HEALTH_ORDER[c.status], cell: c => healthBadge(c.status) },
      { key: 'sev', label: 'Severity', values: c => c.severity || '', sort: c => (c.severity ? SEV_ORDER[c.severity] : 9), cell: c => (c.severity ? sevBadge(c.severity) : '') },
      ...(many ? [{ key: 'forest', label: 'Forest', values: c => c.forest }] : []),
      { key: 'check', label: 'Check', values: c => c.title },
      { key: 'found', label: 'Found', values: c => c.detail, cell: c => el('span', { class: 'small' }, c.detail) }
    ], c => detail(c.title, [['Status', healthBadge(c.status)], ['Severity', c.severity ? sevBadge(c.severity) : null], ['Forest', c.forest], ['CA or address', c.ca], ['Found', c.detail], ['How to fix', c.fix],
      ['Reference', c.reference ? el('a', { href: c.reference, target: '_blank', rel: 'noopener noreferrer' }, c.reference) : null]]), 'No checks match.'),
    el('p', { class: 'small pad' }, 'Addresses are fetched from the audited CA itself. A client on another network can still fail where the CA succeeds: test one certificate end to end on the Certificate test page.'));
}

// ---- Item 3: findings tracker, trend and SOC 2 audit report ----
function adcsFindingsTiles() {
  const s = state.tracker?.summary;
  if (!s) { $('tiles').replaceChildren(tile('none', 'Tracked findings yet')); return; }
  $('tiles').replaceChildren(tile(s.open, 'Open findings', s.open ? 'warn' : 'ok'), tile(s.critical, 'Open critical', s.critical ? 'bad' : 'ok'), tile(s.high, 'Open high', s.high ? 'bad' : ''),
    tile(s.inProgress, 'In progress'), tile(s.accepted, 'Risk accepted'), tile(s.fixed30, 'Fixed in 30 days (verified)', s.fixed30 ? 'ok' : ''), tile(s.medianDaysToFix ?? '–', 'Median days to fix'));
}
const SVGNS = 'http://www.w3.org/2000/svg';
function svgEl(tag, attrs = {}, text) { const n = document.createElementNS(SVGNS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); if (text !== undefined) n.textContent = text; return n; }
function trendChart(trend) {
  const pts = (trend || []).slice(-90);
  if (!pts.length) return el('p', { class: 'small' }, 'No trend yet: one point is added each day an audit runs.');
  const W = 720, H = 200, L = 34, R = 10, T = 22, B = 24;
  const max = Math.max(1, ...pts.map(p => p.open));
  const x = i => L + (pts.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (pts.length - 1));
  const y = v => H - B - (v * (H - T - B)) / max;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, class: 'trend', role: 'img', 'aria-label': `Open AD CS findings per day, last ${pts.length} day(s)` });
  for (const v of [0, Math.round(max / 2), max]) { svg.append(svgEl('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid-line' }), svgEl('text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, String(v))); }
  const series = [['critical', 'sev-critical'], ['high', 'sev-high'], ['medium', 'sev-medium'], ['low', 'sev-low'], ['open', 'sev-open']];
  series.forEach(([k, cls], i) => {
    svg.append(svgEl('polyline', { class: `line ${cls}`, points: pts.map((p, j) => `${x(j).toFixed(1)},${y(p[k] || 0).toFixed(1)}`).join(' ') }));
    svg.append(svgEl('text', { x: L + i * 96, y: 12, class: `legend ${cls}` }, `■ ${k === 'open' ? 'all open' : k}`));
  });
  svg.append(svgEl('text', { x: L, y: H - 6, class: 'axis' }, pts[0].date), svgEl('text', { x: W - R, y: H - 6, 'text-anchor': 'end', class: 'axis' }, pts[pts.length - 1].date));
  return svg;
}
function renderAdcsFindings() {
  const tr = state.tracker;
  if (!tr) return el('div', { class: 'empty' }, 'The findings tracker did not load. Press Refresh.');
  if (!tr.items.length) return noAdcs();
  const many = new Set(tr.items.map(i => i.forest)).size > 1;
  const items = tr.items.filter(i => matches([i.forest, i.title, i.object, i.owner, i.status, i.check, i.note].join(' ')));
  const SRC = { hardening: 'Hardening', control: 'Relay control', issued: 'Issued certificate', health: 'CA health' };
  return el('div', {},
    el('div', { class: 'pad' },
      el('p', {}, el('a', { href: '/api/adcs/report.html', target: '_blank', rel: 'noopener' }, 'Open the SOC 2 audit report'), ' · ',
        el('a', { href: '/api/adcs/evidence-pack.zip', download: '' }, 'Download the evidence pack (zip: report, CSV and JSON files, SHA256SUMS)')),
      el('p', { class: 'small' }, 'Every finding from the AD CS pages lands here with an owner and the exact fix. Fixed is set only by the audit: when a newer audit no longer finds it, the item closes with that audit as its closed date, and reopens if it comes back.'),
      el('h2', {}, 'Open findings over time'), trendChart(tr.trend)),
    el('h2', { class: 'pad' }, 'Findings'),
    grid('adcs-tracker', items, [
      { key: 'sev', label: 'Severity', values: i => i.severity, sort: i => SEV_ORDER[i.severity], cell: i => sevBadge(i.severity) },
      { key: 'status', label: 'Status', values: i => i.status, sort: i => TRACK_ORDER[i.status], cell: i => badge(i.status, TRACK_CLASS[i.status] || '') },
      ...(many ? [{ key: 'forest', label: 'Forest', values: i => i.forest }] : []),
      { key: 'src', label: 'From', values: i => SRC[i.source] || i.source },
      { key: 'title', label: 'Finding', values: i => i.title },
      { key: 'object', label: 'Object', values: i => i.object },
      { key: 'owner', label: 'Owner', values: i => i.owner },
      { key: 'first', label: 'First seen', values: i => day(i.firstSeen), sort: i => i.firstSeen || '' },
      { key: 'closed', label: 'Closed', values: i => day(i.closedAt), sort: i => i.closedAt || '' }
    ], showTracked, 'No findings match.'));
}
function showTracked(i) {
  const owner = el('input', { type: 'text', value: i.owner, 'aria-label': 'Owner', size: '24', maxlength: '100' });
  const status = el('select', { 'aria-label': 'Status' }, ...['Open', 'In progress', 'Risk accepted'].map(s => el('option', { value: s }, s)));
  status.value = i.status === 'Fixed' ? 'Open' : i.status;
  const note = el('textarea', { 'aria-label': 'Note', rows: '3', cols: '40', maxlength: '1000', placeholder: 'Ticket, decision, or for Risk accepted: who accepted it, why, until when' });
  note.value = i.note || '';
  const save = el('button', { type: 'button', onclick: () => withBusy(save, 'Saving…', async () => {
    const body = { owner: owner.value, note: note.value };
    if (i.status !== 'Fixed') body.status = status.value;
    const next = await postJson(`/api/adcs/tracker/${encodeURIComponent(i.id)}`, body);
    await loadAdcsExtras(); render(); showTracked(next);
  }) }, 'Save');
  detail(i.title, [['Severity', sevBadge(i.severity)], ['Status', badge(i.status, TRACK_CLASS[i.status] || '')], ['Forest', i.forest], ['Object', i.object], ['Check', i.check],
    ['What c360 found', i.detail], ['Exact fix', i.fix], ['Owner', i.owner], ['First seen', i.firstSeen ? new Date(i.firstSeen).toLocaleString() : null], ['Last seen', i.lastSeen ? new Date(i.lastSeen).toLocaleString() : null],
    ['Closed', i.closedAt ? `${new Date(i.closedAt).toLocaleString()} (${i.closedBy})` : null], ['Note', i.note],
    ['Reference', i.reference ? el('a', { href: i.reference, target: '_blank', rel: 'noopener noreferrer' }, i.reference) : null],
    ['History', el('div', {}, i.history.map(h => el('div', { class: 'small' }, `${new Date(h.at).toLocaleString()} ${h.by}: ${h.status}${h.note ? ` (${h.note})` : ''}`)))]],
  [el('div', { class: 'renew' }, el('h3', {}, 'Update'),
    el('div', { class: 'row' }, el('label', {}, 'Owner ', owner), i.status === 'Fixed' ? el('span', { class: 'small' }, 'Fixed (verified by the audit)') : el('label', {}, 'Status ', status)),
    el('div', { class: 'row' }, note), el('div', {}, save))]);
}

// ---- Risk trend: one register for every risk c360 finds (AD CS, certificate posture, certificate expiry, detections),
// open risk per day, time to closure against fix-by targets, and a hashed SOC 2 report and evidence pack. Read-only.
const RISK_AREAS = [['AD CS', 'area-adcs'], ['Certificate posture', 'area-posture'], ['Certificate expiry', 'area-expiry'], ['Detections', 'area-detections']];
const RISK_CLASS = { Open: 'g-bad', 'In progress': 'g-warn', 'Risk accepted': 'g-info', Fixed: 'g-ok', 'False positive': '' };
const RISK_ORDER = { Open: 0, 'In progress': 1, 'Risk accepted': 2, Fixed: 3, 'False positive': 4 };
const RISK_PAGE = { 'AD CS': 'adcsfindings', 'Certificate posture': 'posture', 'Certificate expiry': 'expiry', Detections: 'detections' };
async function loadRisk() {
  try { const r = await fetch('/api/risk/trend'); state.risk = r.ok ? await r.json() : null; } catch { state.risk = null; }
}
function riskTiles() {
  const s = state.risk?.summary;
  if (!s) { $('tiles').replaceChildren(tile('none', 'Risk trend loaded')); return; }
  const delta = s.scoreThen === null ? '' : s.score < s.scoreThen ? `, down from ${s.scoreThen}` : s.score > s.scoreThen ? `, up from ${s.scoreThen}` : ', unchanged';
  $('tiles').replaceChildren(tile(s.open, 'Open risk items', s.open ? 'warn' : 'ok'), tile(s.critical + s.high, 'Open critical or high', s.critical + s.high ? 'bad' : 'ok'),
    tile(s.score, `Risk score${delta}${s.scoreThenDate ? ` (${s.scoreThenDate})` : ''}`, s.scoreThen !== null && s.score < s.scoreThen ? 'ok' : ''),
    tile(s.overdue, 'Past the fix-by date', s.overdue ? 'bad' : 'ok'), tile(s.fixed30, 'Fixed in 30 days (verified)', s.fixed30 ? 'ok' : ''),
    tile(s.onTime90 === null ? '–' : `${s.onTime90}%`, 'Fixed on time (90 days)'), tile(s.medianDaysToFix ?? '–', 'Median days to fix'));
}
function riskChart(trend) {
  const pts = (trend || []).slice(-180);
  if (!pts.length) return el('p', { class: 'small' }, 'No trend yet: one point is added each day.');
  const W = 720, H = 210, L = 34, R = 10, T = 22, B = 24;
  const max = Math.max(1, ...pts.map(p => p.open));
  const x = i => L + (pts.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (pts.length - 1));
  const y = v => H - B - (v * (H - T - B)) / max;
  const total = a => (a ? ['critical', 'high', 'medium', 'low'].reduce((n, s) => n + (a[s] || 0), 0) : null);
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, class: 'trend', role: 'img', 'aria-label': `Open risk items per day by area, last ${pts.length} day(s); ${pts[pts.length - 1].open} open on ${pts[pts.length - 1].date}` });
  for (const v of [0, Math.round(max / 2), max]) svg.append(svgEl('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid-line' }), svgEl('text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, String(v)));
  [...RISK_AREAS.map(([a, cls]) => [a, cls, p => total(p.areas[a])]), ['all open', 'sev-open', p => p.open]].forEach(([label, cls, val], i) => {
    const points = pts.map((p, j) => (val(p) === null ? null : `${x(j).toFixed(1)},${y(val(p)).toFixed(1)}`)).filter(Boolean);
    if (points.length) svg.append(svgEl('polyline', { class: `line ${cls}`, points: points.join(' ') }));
    const v = val(pts[pts.length - 1]);   // a dot on the latest day, so a single day still shows
    if (v !== null) svg.append(svgEl('circle', { cx: x(pts.length - 1).toFixed(1), cy: y(v).toFixed(1), r: 3.5, class: `dot ${cls}` }));
    svg.append(svgEl('text', { x: L + i * 128, y: 12, class: `legend ${cls}` }, `■ ${label}`));
  });
  svg.append(svgEl('text', { x: L, y: H - 6, class: 'axis' }, pts[0].date), svgEl('text', { x: W - R, y: H - 6, 'text-anchor': 'end', class: 'axis' }, pts[pts.length - 1].date));
  return svg;
}
function flowChart(flow) {
  const W = 720, H = 170, L = 34, R = 10, T = 22, B = 24;
  const max = Math.max(1, ...flow.flatMap(w => [w.opened, w.closed]));
  const slot = (W - L - R) / flow.length, bw = Math.max(4, slot / 2 - 4);
  const y = v => H - B - (v * (H - T - B)) / max;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, class: 'trend', role: 'img', 'aria-label': `Risk items opened and closed per week, last ${flow.length} weeks` });
  for (const v of [0, max]) svg.append(svgEl('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid-line' }), svgEl('text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'axis' }, String(v)));
  flow.forEach((w, i) => {
    const x0 = L + i * slot + 2;
    svg.append(svgEl('rect', { x: x0, y: y(w.opened), width: bw, height: Math.max(0, H - B - y(w.opened)), class: 'bar bar-opened' }, undefined),
      svgEl('rect', { x: x0 + bw + 2, y: y(w.closed), width: bw, height: Math.max(0, H - B - y(w.closed)), class: 'bar bar-closed' }));
  });
  svg.append(svgEl('text', { x: L, y: 12, class: 'legend bar-opened' }, '■ opened'), svgEl('text', { x: L + 90, y: 12, class: 'legend bar-closed' }, '■ closed'),
    svgEl('text', { x: L, y: H - 6, class: 'axis' }, `week of ${flow[0].week}`), svgEl('text', { x: W - R, y: H - 6, 'text-anchor': 'end', class: 'axis' }, `week of ${flow[flow.length - 1].week}`));
  return svg;
}
const simpleTable = (head, rows) => el('div', { class: 'table-wrap' }, el('table', { class: 'nh-table' }, el('thead', {}, el('tr', {}, head.map(h => el('th', {}, h)))),
  el('tbody', {}, rows.map(r => el('tr', {}, r.map(c => el('td', {}, c ?? '')))))));
function renderRisk() {
  const r = state.risk;
  if (!r) return el('div', { class: 'empty' }, 'The risk trend did not load. Press Refresh.');
  const items = r.items.filter(i => (state.riskAll || (i.status !== 'Fixed' && i.status !== 'False positive')) && matches([i.area, i.severity, i.title, i.object, i.owner, i.status, i.check, i.note].join(' ')));
  const toggle = el('button', { type: 'button', onclick: () => { state.riskAll = !state.riskAll; render(); } }, state.riskAll ? 'Show open and accepted only' : `Show closed items too (${r.items.length} in all)`);
  const pct = v => (v === null ? '' : `${v}%`);
  return el('div', {},
    el('div', { class: 'pad' },
      el('p', {}, el('a', { href: '/api/risk/report.html', target: '_blank', rel: 'noopener' }, 'Open the risk trend report (SOC 2)'), ' · ',
        el('a', { href: '/api/risk/evidence-pack.zip', download: '' }, 'Download the evidence pack (zip: report, register, trend, SHA256SUMS)')),
      el('p', { class: 'small' }, `Every open item counts in the risk score: critical ${r.weights.critical}, high ${r.weights.high}, medium ${r.weights.medium}, low ${r.weights.low}. Fix-by targets: critical ${r.fixByDays.critical} days, high ${r.fixByDays.high}, medium ${r.fixByDays.medium}, low ${r.fixByDays.low}. Items close only on proof: a newer audit or inventory no longer shows them.`
        + (r.startedAt ? ` Kept since ${day(r.startedAt)}; earlier days show AD CS findings only.` : '')),
      el('h2', {}, 'Open risk over time'), riskChart(r.trend),
      el('h2', {}, 'Opened and closed per week'), flowChart(r.flow),
      el('h2', {}, 'By area'),
      simpleTable(['Area', 'Open', 'Critical', 'High', 'Past fix-by', 'Risk accepted', 'Opened (30 days)', 'Fixed (30 days)', 'Median days to fix', 'Score'],
        r.byArea.map(a => [linkButton(a.area, () => go(RISK_PAGE[a.area])), a.open, a.critical, a.high, a.overdue, a.accepted, a.opened30, a.fixed30, a.medianDaysToFix ?? '–', a.score])),
      el('h2', {}, 'Time to closure against the fix-by targets'),
      simpleTable(['Severity', 'Fix by (days)', 'Open', 'Past fix-by', 'Oldest open (days)', 'Fixed (90 days)', 'On time', 'Median days to fix'],
        r.bySeverity.map(s => [sevBadge(s.severity), s.fixBy, s.open, s.overdue, s.oldestOpenDays ?? '–', s.fixed90, pct(s.onTime90) || '–', s.medianDaysToFix ?? '–'])),
      el('h2', {}, 'Age of open items'),
      simpleTable(['Age', 'Critical', 'High', 'Medium', 'Low'], r.aging.map(b => [b.label, b.critical, b.high, b.medium, b.low]))),
    el('h2', { class: 'pad' }, 'Risk register ', toggle),
    grid('risk-register', items, [
      { key: 'sev', label: 'Severity', values: i => i.severity, sort: i => SEV_ORDER[i.severity], cell: i => sevBadge(i.severity) },
      { key: 'status', label: 'Status', values: i => i.status, sort: i => RISK_ORDER[i.status], cell: i => badge(i.status, RISK_CLASS[i.status] || '') },
      { key: 'area', label: 'Area', values: i => i.area },
      { key: 'title', label: 'Item', values: i => i.title },
      { key: 'object', label: 'Object', values: i => i.object },
      { key: 'owner', label: 'Owner', values: i => i.owner || '' },
      { key: 'age', label: 'Age (days)', values: i => String(i.ageDays ?? ''), sort: i => i.ageDays ?? -1, num: true },
      { key: 'due', label: 'Fix by', values: i => (i.overdue ? 'overdue' : day(i.due)), sort: i => i.due || '', cell: i => (i.closedAt ? el('span', { class: 'small' }, `closed ${day(i.closedAt)}`) : i.overdue ? badge(`overdue (${day(i.due)})`, 'g-bad') : day(i.due)) }
    ], showRisk, state.riskAll ? 'No items match.' : 'Nothing open. Use the button above to see closed items.'));
}
function showRisk(i) {
  detail(i.title, [['Severity', sevBadge(i.severity)], ['Status', badge(i.status, RISK_CLASS[i.status] || '')], ['Area', i.area], ['Object', i.object], ['Check', i.check], ['Owner', i.owner],
    ['First seen', i.firstSeen ? new Date(i.firstSeen).toLocaleString() : null], ['Fix by', i.due ? `${day(i.due)} (${i.fixBy} days for ${i.severity})${i.overdue ? ': overdue' : ''}` : null],
    ['Closed', i.closedAt ? `${new Date(i.closedAt).toLocaleString()}${i.closedBy ? ` (${i.closedBy})` : ''}, ${i.daysToClose} days${i.onTime === null ? '' : i.onTime ? ', on time' : ', late'}` : null],
    ['Note', i.note], ['Exact fix', i.fix]],
  [el('p', {}, linkButton(`Open ${RISK_PAGE[i.area] === 'adcsfindings' ? 'Findings and audit report' : i.area === 'Detections' ? 'Detections' : i.area === 'Certificate expiry' ? 'Expiry' : 'Posture'} to work on it`, () => go(RISK_PAGE[i.area]))),
    el('p', { class: 'small' }, 'This page only reads. Owners, status and notes are set where the item lives: AD CS findings on Findings and audit report, alerts on Detections; certificate items close when the certificate is renewed or fixed.')]);
}

// ---- PQC readiness: providers and TLS services against the NSA PQC advisory (PP-26-4956) and CNSA 2.0 (server/pqc.mjs).
// The live check only sends TLS ClientHellos; it runs daily on the server and on "Run the PQC check now".
const LEVEL_CLASS = { 'CNSA 2.0 ready': 'g-ok', 'Post-quantum hybrid': 'g-info', Classical: 'g-warn', Legacy: 'g-bad', 'No answer': '', 'Not checked': '' };
const CLASS_BADGE = { cnsa2: 'g-ok', pqc: 'g-info', cnsa1: 'g-warn', legacy: 'g-bad', unknown: '' };
async function loadPqc() {
  try { const r = await fetch('/api/pqc'); state.pqc = r.ok ? await r.json() : null; } catch { state.pqc = null; }
}
function pqcTiles() {
  const s = state.pqc?.summary;
  if (!s) { $('tiles').replaceChildren(tile('–', 'PQC readiness did not load')); return; }
  $('tiles').replaceChildren(tile(`${s.checked} of ${s.endpoints}`, 'TLS endpoints checked'), tile(s.cnsa2, 'CNSA 2.0 ready (ML-KEM-1024)', s.cnsa2 ? 'ok' : ''),
    tile(s.hybrid, 'Post-quantum hybrid (ML-KEM-768)', s.hybrid ? 'info' : ''), tile(s.classical, 'Classical only (no ML-KEM)', s.classical ? 'warn' : ''),
    tile(s.legacy, 'Legacy (TLS 1.0/1.1 or broken suites)', s.legacy ? 'bad' : ''), tile(`${s.providersPqc} of ${s.providers}`, 'Providers that can issue ML-DSA-87'),
    tile(s.belowCnsa1, 'Certificates below CNSA 1.0 (RSA 2048, P-256)', s.belowCnsa1 ? 'warn' : ''), tile(s.caBelowRule, 'CA keys below RSA 3072 / P-384', s.caBelowRule ? 'warn' : ''));
}
const levelBadge = l => badge(l, LEVEL_CLASS[l] || '');
const classBadge = (c, label) => badge(label || state.pqc?.classLabels?.[c] || c, CLASS_BADGE[c] || '');
const kx = r => (r?.groups || []).filter(g => /MLKEM|Kyber/i.test(g)).join(', ') || (r?.reachable ? 'none' : '');
const protos = r => (r?.reachable ? Object.entries(r.versions || {}).filter(([, on]) => on).map(([v]) => v.replace('TLS ', '')).sort().join(', ') : '');
function pqcEndpointRows(e) {
  const r = e.result;
  return [['Endpoint', `${e.host}:${e.port}${e.label ? ` (${e.label})` : ''}`], ['Readiness', levelBadge(e.level)], ['Checked', r?.checkedAt ? new Date(r.checkedAt).toLocaleString() : 'not yet'],
    ['Protocols', protos(r) || null], ['Key exchange groups (TLS 1.3)', (r?.groups || []).join(', ') || null], ['TLS 1.3 suites', (r?.suites13 || []).join(', ') || null],
    ['TLS 1.2 suites', (r?.suites12 || []).join(', ') || null], ['Server certificate', r?.certificate ? `${r.certificate.keyAlgorithm}, ${r.certificate.subject}, issued by ${r.certificate.issuer}` : null]];
}
const findingList = f => el('ul', {}, f.map(x => el('li', {}, badge(x.sev === 'ok' ? 'OK' : x.sev === 'bad' ? 'Fix now' : x.sev === 'warn' ? 'Plan' : 'Note', `g-${x.sev}`), ' ', x.text)));
function showPqcEndpoint(e) { detail(`${e.host}:${e.port}`, pqcEndpointRows(e), [el('h3', {}, 'Against the NSA advisory'), findingList(e.findings)]); }
function showPqcProvider(p) {
  const rd = p.readiness;
  detail(p.name, [['Kind', p.kind], ['In use here', p.inUse ? 'yes' : p.off ? 'collector off (no account connected)' : 'no'],
    ['Can issue (classical)', el('span', {}, p.classical.map(a => [classBadge(classOf(a), a), ' ']))],
    ['Can issue or hold (post-quantum)', p.pqc.length ? el('span', {}, p.pqc.map(a => [classBadge(classOf(a), a), ' '])) : 'nothing yet'],
    ['Post-quantum status', p.pqcStatusLabel], ['Vendor notes', p.pqcNote], ['Best option for NSA', classBadge(rd.best, rd.bestLabel)],
    ['Issued here, by key', rd.issuedAlgorithms.length ? el('span', {}, rd.issuedAlgorithms.map(a => [classBadge(a.cls, `${a.alg}: ${a.n}`), ' '])) : null],
    ['Keys held (HSM)', (p.heldKeys || []).length ? el('span', {}, p.heldKeys.map(a => [classBadge(a.cls, `${a.alg}: ${a.n}`), ' '])) : null],
    ['CA keys', (p.caKeys || []).length ? el('div', {}, p.caKeys.map(n => el('div', {}, `${n.role || 'CA'} ${n.name}: ${n.alg || 'unknown'}${n.offline ? ' (offline)' : ''} `, classBadge(classOf(n.alg))))) : null],
    ['Source', el('a', { href: p.source, target: '_blank', rel: 'noopener noreferrer' }, `${p.source} (checked ${state.pqc.catalogChecked})`)]],
  [el('h3', {}, 'Against the NSA advisory'), findingList(rd.findings.length ? rd.findings : [{ sev: 'ok', text: 'Nothing to act on from this provider\'s catalog and inventory.' }]),
    el('h3', {}, 'Endpoints'), p.endpoints.length ? el('div', {}, p.endpoints.map(e => el('div', {}, linkButton(`${e.host}:${e.port}`, () => showPqcEndpoint(e)), ' ', levelBadge(e.level), ` ${protos(e.result)}`))) : el('p', { class: 'small' }, p.endpointNote || 'No endpoint to check.')]);
}
// Same classes as server/pqc.mjs classifyAlgorithm, for badges on catalog entries.
function classOf(alg) {
  const a = String(alg || '').toUpperCase().replace(/_/g, '-');
  if (/ML-?DSA-?87|ML-?KEM-?1024|\bLMS\b|XMSS/.test(a)) return 'cnsa2';
  if (/ML-?DSA|ML-?KEM|SLH-?DSA/.test(a)) return 'pqc';
  const rsa = a.match(/^RSA\D*(\d+)/);
  if (rsa) return Number(rsa[1]) >= 3072 ? 'cnsa1' : 'legacy';
  if (/P-?384|P-?521/.test(a)) return 'cnsa1';
  return a ? 'legacy' : 'unknown';
}
// Safe TLS cipher suites and key exchange groups, scored from public guidelines (content and scoring in ciphers.js).
const SAFETY_CLASS = { Best: 'g-ok', Good: 'g-info', Acceptable: 'g-warn', 'Only if needed': 'g-bad' };
function pqcCipherTables() {
  const C = window.C360_CIPHERS;
  if (!C) return [el('div', { class: 'empty' }, 'Cipher table did not load (ciphers.js).')];
  const src = k => C.SOURCES.find(x => x.key === k);
  const scoreCols = [
    { key: 'score', label: 'Safety score', values: x => String(C.score(x)), num: true, sort: x => C.score(x) },
    { key: 'band', label: 'Rating', values: x => C.band(C.score(x)), sort: x => C.score(x), cell: x => badge(C.band(C.score(x)), SAFETY_CLASS[C.band(C.score(x))]) }
  ];
  const sourceCols = ['iana', 'mozilla', 'nist', 'bsi', 'cnsa'].map(k => ({ key: k, label: src(k).label, values: x => String(x[k]), sort: x => C.POINTS[k][String(x[k])] }));
  const suites = C.SUITES.filter(x => matches([x.name, x.enc, x.kx, x.auth].join(' ')));
  const groups = C.GROUPS.filter(x => matches([x.name, x.type].join(' ')));
  return [
    el('h2', { class: 'pad' }, 'Safe TLS cipher suites, scored'),
    el('p', { class: 'small pad' }, 'Every TLS 1.3 and TLS 1.2 cipher suite with forward secrecy that at least one of the sources below still recommends. Suites without forward secrecy (RSA key transport), with SHA-1, 3DES, RC4 or CBC with SHA-1 are left out: no source in this list recommends them.'),
    grid('pqc-ciphers', suites, [
      { key: 'name', label: 'Cipher suite', values: x => x.name, cell: x => el('span', {}, el('code', {}, x.name), el('div', { class: 'small' }, x.code)) },
      { key: 'tls', label: 'TLS', values: x => x.tls },
      ...scoreCols,
      { key: 'kx', label: 'Key exchange', values: x => x.kx },
      { key: 'auth', label: 'Authentication', values: x => x.auth },
      { key: 'enc', label: 'Encryption', values: x => x.enc },
      { key: 'bits', label: 'Key bits', values: x => String(x.bits), num: true, sort: x => x.bits },
      { key: 'aead', label: 'AEAD', values: x => (x.aead ? 'yes' : 'no') },
      ...sourceCols,
      { key: 'ssllabs', label: src('ssllabs').label, values: x => String(C.POINTS.ssllabs[x.bits]), num: true, sort: x => C.POINTS.ssllabs[x.bits] }
    ], null, 'No cipher suites match.'),
    el('h2', { class: 'pad' }, 'Key exchange groups, scored'),
    el('p', { class: 'small pad' }, 'The group decides whether a TLS 1.3 connection is quantum-safe: only the ML-KEM groups are. The classical groups score high because they are safe today against classical attackers; they are not safe against a future quantum computer ("harvest now, decrypt later").'),
    grid('pqc-groups', groups, [
      { key: 'name', label: 'Group', values: x => x.name, cell: x => el('span', {}, el('code', {}, x.name), el('div', { class: 'small' }, `IANA ${x.code}`)) },
      { key: 'type', label: 'Type', values: x => x.type },
      { key: 'qs', label: 'Quantum-safe', values: x => (x.quantumSafe ? 'yes' : 'no'), cell: x => badge(x.quantumSafe ? 'yes' : 'no', x.quantumSafe ? 'g-ok' : 'g-warn') },
      ...scoreCols,
      ...sourceCols
    ], null, 'No groups match.'),
    el('div', { class: 'pad' },
      el('p', { class: 'small' }, C.NOTE),
      el('h3', {}, 'Sources'),
      el('ul', {}, C.SOURCES.map(x => el('li', {}, el('a', { href: x.url, target: '_blank', rel: 'noopener noreferrer' }, x.label), `: ${x.what}`))))
  ];
}
function renderPqc() {
  const v = state.pqc;
  if (!v) return el('div', { class: 'empty' }, 'PQC readiness did not load. Press Refresh.');
  const run = el('button', { type: 'button', onclick: e => withBusy(e.currentTarget, 'Checking TLS endpoints…', async () => {
    const r = await fetch('/api/pqc/scan', { method: 'POST', headers: { 'X-C360-Request': '1' } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
    state.pqc = await r.json(); render();
  }) }, 'Run the PQC check now');
  const providers = v.providers.filter(p => matches([p.name, p.kind, p.pqcStatusLabel, ...p.endpoints.map(e => e.host)].join(' ')));
  const services = v.services.filter(e => matches([e.host, e.label, e.level].join(' ')));
  const worstLevel = p => (p.endpoints.length ? p.endpoints.map(e => e.level).sort((a, b) => v.levels.indexOf(b) - v.levels.indexOf(a))[0] : 'Not checked');
  return el('div', {},
    el('div', { class: 'pad' },
      el('p', {}, 'Scored against the NSA advisory ', el('a', { href: v.advisory.url, target: '_blank', rel: 'noopener noreferrer' }, `${v.advisory.id} "${v.advisory.title}"`), ` (${v.advisory.published}) and CNSA 2.0. `,
        v.scannedAt ? `Last live TLS check ${new Date(v.scannedAt).toLocaleString()}. ` : 'No live TLS check yet. ', run),
      el('h2', {}, 'Deadlines'),
      simpleTable(['Date', 'Days left', 'What', 'Source'], (v.deadlines || []).map(d => [d.date, d.daysLeft, d.what, d.source])),
      el('p', { class: 'small' }, 'For high-value and high-impact systems. Classical-only 256-bit curves (P-256, X25519, Ed25519) are graded Warn since the 2026-12-02 ONCD/NSA/CISA statement on newly found weaknesses; ML-KEM hybrids keep their grade.'),
      el('h2', {}, 'The six NSA actions and where c360 helps'),
      simpleTable(['#', 'NSA action', 'In c360'], v.actions.map(a => [a.n, a.title, a.c360]))),
    el('h2', { class: 'pad' }, 'Certificate providers'),
    el('p', { class: 'small pad' }, 'Every column header is a dropdown: sort, search its values and tick the ones to show. Columns with several values per provider (key types, algorithms, endpoints) list each value on its own, so you can pick, for example, every provider that can issue ML-DSA-87.'),
    grid('pqc-providers', providers, [
      { key: 'name', label: 'Provider', values: p => p.name },
      { key: 'kind', label: 'Kind', values: p => p.kind },
      { key: 'use', label: 'In use', values: p => (p.inUse ? 'yes' : 'off') },
      { key: 'classical', label: 'Classical key types', values: p => p.classical, cell: p => p.classical.join(', '), sort: p => p.classical.length },
      { key: 'strongest', label: 'Strongest classical', values: p => p.classical.filter(a => classOf(a) === 'cnsa1'), cell: p => p.classical.filter(a => classOf(a) === 'cnsa1').join(', ') || p.classical.join(', ') },
      { key: 'pqc', label: 'Post-quantum it can issue', values: p => (p.pqc.length ? p.pqc : ['none yet']), cell: p => p.pqc.join(', ') || 'none yet', sort: p => p.pqc.length },
      { key: 'status', label: 'PQC status', values: p => p.pqcStatusLabel },
      { key: 'best', label: 'Best for NSA', values: p => p.readiness.bestLabel || '', sort: p => ['unknown', 'legacy', 'cnsa1', 'pqc', 'cnsa2'].indexOf(p.readiness.best), cell: p => classBadge(p.readiness.best, p.readiness.bestLabel) },
      { key: 'issued', label: 'Issued here below CNSA 1.0', values: p => String(p.readiness.issuedClasses.legacy || 0), num: true, sort: p => p.readiness.issuedClasses.legacy || 0 },
      { key: 'tls', label: 'Endpoint TLS', values: p => worstLevel(p), sort: p => v.levels.indexOf(worstLevel(p)), cell: p => levelBadge(worstLevel(p)) },
      { key: 'kx', label: 'ML-KEM on endpoint', values: p => [...new Set(p.endpoints.flatMap(e => kx(e.result).split(', ')).filter(Boolean))], cell: p => p.endpoints.map(e => kx(e.result)).filter(Boolean).join('; ') },
      { key: 'source', label: 'Vendor source', values: p => { try { return new URL(p.source).hostname; } catch { return ''; } } }
    ], showPqcProvider, 'No providers match.'),
    el('h2', { class: 'pad' }, 'TLS services (from the TLS sweep and pqc.endpoints)'),
    grid('pqc-services', services, [
      { key: 'target', label: 'Service', values: e => `${e.host}:${e.port}` },
      { key: 'name', label: 'Certificate name', values: e => e.label },
      { key: 'level', label: 'Readiness', values: e => e.level, sort: e => v.levels.indexOf(e.level), cell: e => levelBadge(e.level) },
      { key: 'proto', label: 'Protocols', values: e => protos(e.result) },
      { key: 'kx', label: 'ML-KEM groups', values: e => kx(e.result) },
      { key: 'cert', label: 'Certificate key', values: e => e.result?.certificate?.keyAlgorithm || '' }
    ], showPqcEndpoint, 'No TLS services yet: the TLS sweep has not found any, or none match.'),
    ...pqcCipherTables(),
    el('h2', { class: 'pad' }, 'Every certificate by NSA class'),
    el('div', { class: 'pad' }, simpleTable(['Class', 'Certificates', 'What to do'], [
      [classBadge('cnsa2'), v.classes.cnsa2, 'Done: ML-DSA-87.'], [classBadge('pqc'), v.classes.pqc, 'Post-quantum; move to ML-DSA-87 where CNSA 2.0 applies.'],
      [classBadge('cnsa1'), v.classes.cnsa1, 'NSA interim (RSA 3072+, P-384): replace with ML-DSA-87 as providers and clients allow.'],
      [classBadge('legacy'), v.classes.legacy, 'Below CNSA 1.0 (RSA 2048, P-256): reissue at RSA 3072+ or P-384 at the next renewal; owners and dates are on Posture and Expiry.'],
      [classBadge('unknown'), v.classes.unknown, 'Key algorithm not reported by the source.']])));
}

// ---- Detections: hunting rules for certificate, private key and app credential abuse, mapped to MITRE ATT&CK.
// Read-only towards Defender and Entra (server/detections.mjs); people set status, notes and suppressions here.
const ALERT_CLASS = { New: 'g-bad', Investigating: 'g-warn', 'False positive': '', Resolved: 'g-ok' };
const ALERT_ORDER = { New: 0, Investigating: 1, Resolved: 2, 'False positive': 3 };
const RUN_LABEL = { ok: ['Running', 'g-ok'], permission: ['Needs permission', 'g-warn'], error: ['Failing', 'g-bad'], off: ['Not running', ''] };
const SOURCE_LABEL = { defender: 'Defender advanced hunting', entra: 'Entra audit log', aws: 'AWS CloudTrail', gcp: 'Google Cloud audit logs', inventory: 'c360 inventory' };
const PERMISSION_KIND = { defender: 'Microsoft Graph, application, read-only', entra: 'Microsoft Graph, application, read-only', aws: 'IAM action on the c360-collector user, read-only', gcp: 'IAM role on the c360-collector service account, read-only' };
const CLOUD_NAME = { aws: 'AWS', gcp: 'Google Cloud' };
const runBadge = r => badge(RUN_LABEL[r.state]?.[0] || r.state, RUN_LABEL[r.state]?.[1] || '');
const mitreLink = id => el('a', { href: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer' }, id);
async function loadDetections() {
  try { const r = await fetch('/api/detections'); state.detections = r.ok ? await r.json() : null; } catch { state.detections = null; }
}
function detectionTiles() {
  const d = state.detections?.summary;
  if (!d) { $('tiles').replaceChildren(tile('–', 'Detections did not load')); return; }
  $('tiles').replaceChildren(tile(d.open, 'Open alerts', d.open ? 'warn' : 'ok'), tile(d.highOrCritical, 'Open, high or critical', d.highOrCritical ? 'bad' : ''),
    tile(d.new, 'New, not yet looked at', d.new ? 'warn' : ''), tile(`${d.running} of ${d.rules}`, 'Rules running', d.running === d.rules ? 'ok' : 'warn'),
    tile(d.needPermission, 'Rules waiting for a permission', d.needPermission ? 'warn' : ''), tile(d.failing, 'Rules failing', d.failing ? 'bad' : ''),
    tile(`${d.techniquesRunning} of ${d.techniques}`, 'MITRE ATT&CK techniques watched'), tile(d.suppressed, 'Alerts suppressed (tuned out)'));
}
function renderDetections() {
  const d = state.detections;
  if (!d) return el('div', { class: 'empty' }, 'Detections did not load. Press Refresh.');
  const showSup = Boolean(state.showSuppressed);
  const alerts = d.alerts.filter(a => (showSup || !a.suppressed) && matches([a.rule, a.ruleId, a.entity.name, a.actor, a.summary, a.status, a.note, ...a.mitre].join(' ')));
  const waiting = d.rules.filter(r => r.run.state === 'permission' && (r.source === 'defender' || r.source === 'entra'));
  // AWS and Google Cloud rules that are off or blocked: one setup command per cloud (it connects or repairs it).
  const clouds = ['aws', 'gcp'].filter(src => d.setup?.[src] && d.rules.some(r => r.source === src && r.run.state !== 'ok'));
  const supToggle = el('input', { type: 'checkbox' });
  supToggle.checked = showSup;
  supToggle.addEventListener('change', () => { state.showSuppressed = supToggle.checked; render(); });
  return el('div', {},
    el('div', { class: 'pad' },
      el('p', {}, d.collectedAt ? `Last detection run ${new Date(d.collectedAt).toLocaleString()} on ${d.collectedOn}. Rules look back one day and run with every collection.` : 'The detections collector has not run yet. It runs with the hourly collection, or press Run collectors now on the Collectors page.'),
      waiting.length ? el('div', { class: 'cmd' }, el('p', {}, `${waiting.length} rule${waiting.length === 1 ? ' waits' : 's wait'} for a read-only Microsoft Graph permission on the collector app (${[...new Set(waiting.map(r => r.permission))].join(' and ')}). On ${state.hostName}, in PowerShell 7, as a Global Administrator or Privileged Role Administrator, from the c360 folder:`),
        cmdBox(state.hostName, `pwsh -File .\\${d.grantScript.replace(/\//g, '\\')} -Apply`)) : null,
      ...clouds.map(src => el('div', { class: 'cmd' }, el('p', {}, `The ${CLOUD_NAME[src]} rules are not running (${d.rules.find(r => r.source === src && r.run.state !== 'ok').run.message || 'not run yet'}). On ${state.hostName}, in PowerShell 7, from the c360 folder (it connects ${CLOUD_NAME[src]} read-only, or repairs the connection):`),
        cmdBox(state.hostName, `pwsh -File .\\${d.setup[src].replace(/\//g, '\\')} -Apply`)))),
    el('h2', { class: 'pad' }, 'Alerts'),
    el('div', { class: 'pad small' }, el('label', { class: 'check' }, supToggle, ` Show suppressed alerts (${d.summary.suppressed})`)),
    grid('detections-alerts', alerts, [
      { key: 'sev', label: 'Severity', values: a => a.severity, sort: a => SEV_ORDER[a.severity], cell: a => sevBadge(a.severity) },
      { key: 'status', label: 'Status', values: a => (a.suppressed ? 'Suppressed' : a.status), sort: a => ALERT_ORDER[a.status], cell: a => (a.suppressed ? badge('Suppressed', '') : badge(a.status, ALERT_CLASS[a.status] || '')) },
      { key: 'rule', label: 'Detection', values: a => a.rule },
      { key: 'mitre', label: 'ATT&CK', values: a => a.mitre },
      { key: 'entity', label: 'On', values: a => a.entity.name, cell: a => el('span', {}, a.entity.name, el('span', { class: 'small' }, ` (${a.entity.kind})`)) },
      { key: 'actor', label: 'By', values: a => a.actor || '' },
      { key: 'at', label: 'When', values: a => day(a.at), sort: a => a.at, cell: a => new Date(a.at).toLocaleString() }
    ], showAlert, d.alerts.length ? 'No alerts match.' : 'No alerts. Every running rule came back clean.'),
    el('h2', { class: 'pad' }, 'Rules'),
    grid('detections-rules', d.rules, [
      { key: 'id', label: 'Rule', values: r => `${r.id} ${r.title}`, cell: r => el('span', {}, el('strong', {}, r.id), ` ${r.title}`) },
      { key: 'state', label: 'State', values: r => RUN_LABEL[r.run.state]?.[0] || r.run.state, cell: r => runBadge(r.run) },
      { key: 'source', label: 'Source', values: r => SOURCE_LABEL[r.source] },
      { key: 'sev', label: 'Severity', values: r => r.severity, sort: r => SEV_ORDER[r.severity], cell: r => sevBadge(r.severity) },
      { key: 'mitre', label: 'ATT&CK', values: r => r.mitre.map(m => m.id) },
      { key: 'alerts', label: 'Alerts, 30 days', values: r => r.alerts30, sort: r => r.alerts30, num: true },
      { key: 'sup', label: 'Suppressions', values: r => r.suppressions, sort: r => r.suppressions, num: true }
    ], showRule, 'No rules.'),
    el('h2', { class: 'pad' }, 'MITRE ATT&CK coverage'),
    el('div', { class: 'pad' }, el('p', { class: 'small' }, 'Each technique the rules look for, by tactic. Green: at least one rule for it ran on the last collection. Grey: its rules are not running yet.'),
      el('div', { class: 'attack-grid' }, [...new Set(d.coverage.map(c => c.tactic))].map(tac => el('div', { class: 'attack-col' }, el('h3', {}, tac),
        ...d.coverage.filter(c => c.tactic === tac).map(c => el('div', { class: `attack-cell ${c.running ? 'on' : 'off'}` }, mitreLink(c.id), el('div', {}, c.name), el('div', { class: 'small' }, `Rules ${c.rules.join(', ')}`))))))),
    d.suppressions.length ? el('div', {}, el('h2', { class: 'pad' }, 'Suppressions'),
      grid('detections-sup', d.suppressions, [
        { key: 'rule', label: 'Rule', values: x => x.ruleId },
        { key: 'entity', label: 'On', values: x => x.entity },
        { key: 'reason', label: 'Reason', values: x => x.reason },
        { key: 'by', label: 'By', values: x => x.by },
        { key: 'until', label: 'Until', values: x => day(x.until), sort: x => x.until },
        { key: 'act', label: 'Action', values: x => x.id, cell: x => el('button', { type: 'button', onclick: e => { e.stopPropagation(); const b = e.currentTarget; withBusy(b, 'Removing…', async () => { await postJson(`/api/detections/suppressions/${encodeURIComponent(x.id)}/remove`); await loadDetections(); render(); }); } }, 'Remove') }
      ], null, 'No suppressions.')) : null);
}
function showRule(r) {
  detail(`${r.id} ${r.title}`, [['State', el('div', {}, runBadge(r.run), r.run.message ? el('div', { class: 'small' }, r.run.message) : null)], ['Source', SOURCE_LABEL[r.source]],
    ['Severity', sevBadge(r.severity)], ['MITRE ATT&CK', el('div', {}, r.mitre.map(m => el('div', {}, mitreLink(m.id), ` ${m.name} (${m.tactic})`)))],
    ['What it means', r.what], ['False positives', r.falsePositives], ['What to do', el('ol', {}, r.response.map(x => el('li', {}, x)))],
    ['Last run', r.run.ranAt ? `${new Date(r.run.ranAt).toLocaleString()}${r.run.rows !== null && r.run.rows !== undefined ? `: ${r.run.rows} rows, ${r.run.hits} hits` : ''}` : null],
    ['Permission', r.permission ? `${r.permission} (${PERMISSION_KIND[r.source]})` : 'none: uses c360\'s own inventory']],
  [r.kql ? cmdBox('KQL (paste into Defender > Hunting > Advanced hunting to run it yourself)', r.kql) : null]);
}
function showAlert(a) {
  const rule = state.detections.rules.find(r => r.id === a.ruleId);
  const status = el('select', { 'aria-label': 'Status' }, ...['New', 'Investigating', 'False positive', 'Resolved'].map(x => el('option', { value: x }, x)));
  status.value = a.status;
  const note = el('textarea', { 'aria-label': 'Note', rows: '3', cols: '40', maxlength: '1000', placeholder: 'What you checked and what you found. Needed for False positive and Resolved.' });
  note.value = a.note || '';
  const save = el('button', { type: 'button', onclick: () => withBusy(save, 'Saving…', async () => {
    const next = await postJson(`/api/detections/alerts/${encodeURIComponent(a.id)}`, { status: status.value, note: note.value });
    await loadDetections(); render(); showAlert(state.detections.alerts.find(x => x.id === next.id) || { ...a, ...next });
  }) }, 'Save');
  const reason = el('input', { type: 'text', 'aria-label': 'Why this is expected', size: '40', maxlength: '500', placeholder: 'Why this is expected, and who said so' });
  const days = el('input', { type: 'number', 'aria-label': 'Days', min: '1', max: '365', value: '90', size: '4' });
  const suppress = el('button', { type: 'button', onclick: () => withBusy(suppress, 'Suppressing…', async () => {
    await postJson('/api/detections/suppressions', { alertId: a.id, reason: reason.value, days: Number(days.value) });
    await loadDetections(); render(); showAlert(state.detections.alerts.find(x => x.id === a.id) || a);
  }) }, 'Suppress similar');
  detail(a.rule, [['Severity', sevBadge(a.severity)], ['Status', a.suppressed ? badge('Suppressed', '') : badge(a.status, ALERT_CLASS[a.status] || '')], ['When', new Date(a.at).toLocaleString()],
    ['On', `${a.entity.name} (${a.entity.kind})`], ['By', a.actor], ['What happened', a.summary],
    ['MITRE ATT&CK', el('div', {}, (rule?.mitre || []).map(m => el('div', {}, mitreLink(m.id), ` ${m.name} (${m.tactic})`)))],
    ['Why it matters', rule?.what], ['False positives', rule?.falsePositives], ['What to do', rule ? el('ol', {}, rule.response.map(x => el('li', {}, x))) : null],
    ['Evidence', el('dl', { class: 'evidence' }, Object.entries(a.evidence || {}).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]))],
    ['Note', a.note], ['First seen by c360', a.firstSeen ? new Date(a.firstSeen).toLocaleString() : null],
    ['History', a.history?.length ? el('div', {}, a.history.map(h => el('div', { class: 'small' }, `${new Date(h.at).toLocaleString()} ${h.by}: ${h.status}${h.note ? ` (${h.note})` : ''}`))) : null]],
  [el('div', { class: 'renew' }, el('h3', {}, 'Triage'), el('div', { class: 'row' }, el('label', {}, 'Status ', status)), el('div', { class: 'row' }, note), el('div', {}, save)),
    a.suppressed ? el('p', { class: 'small' }, 'Suppressed: alerts from this rule on this item are hidden until the suppression ends or is removed (Suppressions, below the rules).')
      : el('div', { class: 'renew' }, el('h3', {}, 'Suppress similar (tuning)'),
        el('p', { class: 'small' }, `Hide future alerts from rule ${a.ruleId} on ${a.entity.name}. The reason and your name are kept, and it ends on its own.`),
        el('div', { class: 'row' }, reason, el('label', {}, 'Days ', days), suppress))]);
}

// ---- AD CS targets: point the audit at a CA ----
function adcsTargetsTiles() {
  const t = state.targets?.targets || [];
  $('tiles').replaceChildren(tile(t.length, 'AD CS targets'), tile(t.filter(x => x.enabled).length, 'Audited daily'), tile(t.filter(x => x.last?.ok).length, 'Last run OK', 'ok'),
    tile(t.filter(x => x.last && !x.last.ok).length, 'Last run failed', t.some(x => x.last && !x.last.ok) ? 'bad' : ''), tile(t.filter(x => x.runPending).length, 'Waiting for the next run'));
}
function targetAction(t, verb, btn) {
  const words = { run: 'Asking for a run…', pause: 'Pausing…', resume: 'Resuming…', remove: 'Removing…' };
  return withBusy(btn, words[verb], async () => {
    if (verb === 'run') await postJson(`/api/adcs/targets/${encodeURIComponent(t.id)}/run`);
    else if (verb === 'remove') await postJson(`/api/adcs/targets/${encodeURIComponent(t.id)}/remove`);
    else await postJson(`/api/adcs/targets/${encodeURIComponent(t.id)}`, { enabled: verb === 'resume' });
    await loadAdcsExtras(); render();
  });
}
function renderAdcsTargets() {
  const data = state.targets;
  if (!data) return el('div', { class: 'empty' }, 'The AD CS targets did not load. Press Refresh.');
  const targets = data.targets.filter(t => matches([t.id, t.name, t.vm, t.secret, t.owner, t.last?.forest].join(' ')));
  const vault = data.vault || 'c360';
  const f = { name: el('input', { type: 'text', 'aria-label': 'Name', placeholder: 'e.g. Fabrikam Issuing CA', size: '22' }), server: el('input', { type: 'text', 'aria-label': 'CA server', placeholder: 'ca01.contoso.example', size: '22' }),
    vm: el('input', { type: 'text', 'aria-label': 'VM name (only for a CA VM on this host)', placeholder: 'or Hyper-V VM name', size: '16' }),
    secret: el('input', { type: 'text', 'aria-label': 'Vault secret', placeholder: 'vault secret name', size: '18' }), user: el('input', { type: 'text', 'aria-label': 'User (optional)', placeholder: 'only if the secret is a password', size: '20' }),
    owner: el('input', { type: 'text', 'aria-label': 'Owner', value: 'PKI team', size: '14' }) };
  const out = el('div', {});
  const add = el('button', { type: 'button', onclick: () => withBusy(add, 'Adding target…', async () => {
    const server = f.server.value.trim(), vm = f.vm.value.trim();
    const t = await postJson('/api/adcs/targets', { name: f.name.value, connect: server || !vm ? 'network' : 'hyperv', server, vm, secret: f.secret.value, user: f.user.value, owner: f.owner.value });
    await loadAdcsExtras(); render();
    $('view').append(el('div', { class: 'pad' }, el('p', {}, `Added ${t.name} (${t.id}). Its first audit runs within 15 minutes. If the login is not in the vault yet, store it once on ${state.hostName}, in PowerShell 7:`), cmdBox(state.hostName, `Set-Secret -Vault ${vault} -Name '${t.secret}' -Secret (Get-Credential)`)));
  }) }, 'Add target');
  const runAll = el('button', { type: 'button', onclick: () => withBusy(runAll, 'Asking for a run…', async () => { await postJson('/api/adcs/targets/all/run'); await loadAdcsExtras(); render(); }) }, 'Run all now');
  return el('div', {},
    el('div', { class: 'pad' },
      el('p', {}, `Each target is a CA the AD CS audit reads: its templates and rights, the certificates it issued, and its hierarchy and health. ${state.hostName.charAt(0).toUpperCase() + state.hostName.slice(1)} audits every enabled target once a day after 04:23, and within 15 minutes of Add or Run now (scheduled task "c360 AD CS audit").`),
      el('p', { class: 'small' }, `A target is a CA server that ${state.hostName} reads over the network (LDAP, remote registry, the CertEnroll share, the CA's own interface and plain HTTP; no remoting, nothing runs on the CA), with a read-only login in the vault "${vault}" on ${state.hostName}. A CA that runs as a Hyper-V VM on ${state.hostName} can instead be read by PowerShell Direct (give its VM name). The login must be a full login (PSCredential); c360 never sees or stores the password.`),
      el('div', {}, runAll)),
    grid('adcs-targets', targets, [
      { key: 'name', label: 'Target', values: t => t.name, cell: t => el('span', {}, el('strong', {}, t.name), el('span', { class: 'small' }, ` (${t.id})`)) },
      { key: 'vm', label: 'CA', values: t => (t.connect === 'local' ? `${state.hostName} itself` : t.connect === 'network' ? t.server : `VM ${t.vm}`) },
      { key: 'secret', label: 'Vault secret', values: t => t.secret || '' },
      { key: 'owner', label: 'Owner', values: t => t.owner },
      { key: 'forest', label: 'Forest', values: t => t.last?.forest || '' },
      { key: 'last', label: 'Last run', values: t => (t.last?.at ? day(t.last.at) : 'never'), sort: t => t.last?.at || '',
        cell: t => el('span', { class: 'small' }, t.last?.at ? `${new Date(t.last.at).toLocaleString()}: ` : 'never', t.last ? badge(t.last.ok ? 'OK' : 'Failed', t.last.ok ? 'g-ok' : 'g-bad') : null, t.last && t.last.message !== 'ok' ? ` ${t.last.message}` : '') },
      { key: 'state', label: 'State', values: t => (!t.enabled ? 'paused' : t.runPending ? 'run requested' : 'daily'), cell: t => badge(!t.enabled ? 'Paused' : t.runPending ? 'Run requested' : 'Daily', t.enabled ? (t.runPending ? 'g-info' : 'g-ok') : '') },
      { key: 'act', label: 'Action', values: t => t.id, cell: t => el('div', {},
          el('button', { type: 'button', onclick: e => { e.stopPropagation(); targetAction(t, 'run', e.currentTarget); } }, 'Run now'), ' ',
          el('button', { type: 'button', onclick: e => { e.stopPropagation(); targetAction(t, t.enabled ? 'pause' : 'resume', e.currentTarget); } }, t.enabled ? 'Pause' : 'Resume'), ' ',
          el('button', { type: 'button', onclick: e => { e.stopPropagation(); targetAction(t, 'remove', e.currentTarget); } }, 'Remove')) }
    ], t => detail(t.name, [['Id', t.id], ['Connect', t.connect === 'local' ? `runs on ${state.hostName}` : t.connect === 'network' ? `${t.server} over the network from ${state.hostName} (Active Directory ${t.domain || t.server.replace(/^[^.]+\./, '')})` : `Hyper-V VM ${t.vm} on ${state.hostName} (PowerShell Direct)`], ['Vault secret', t.secret ? `${t.secret} in vault ${vault}` : null],
      ['User', t.user], ['Owner of its findings', t.owner], ['Added', `${new Date(t.addedAt).toLocaleString()} by ${t.addedBy}`], ['Last run', t.last?.at ? `${new Date(t.last.at).toLocaleString()} on ${t.last.ranOn || state.hostName}` : 'never'],
      ['Result', t.last?.message], ['Forest', t.last?.forest]], [cmdBox(state.hostName, `Set-Secret -Vault ${vault} -Name '${t.secret || '<secret>'}' -Secret (Get-Credential)`)]),
    data.listExists ? 'No targets. Add one below.' : `No targets yet. The first scheduled run on ${state.hostName} makes the list from .env (C360_CA_VM and C360_ADCS_TARGETS), or add one below.`),
    el('div', { class: 'pad renew' }, el('h3', {}, 'Add an AD CS target'),
      el('div', { class: 'row' }, f.name, f.server, f.vm, f.secret, f.user, f.owner, add),
      el('p', { class: 'small' }, `Then store its login once on ${state.hostName} (you type the password into Windows, never into c360 or a chat): Set-Secret -Vault ${vault} -Name <secret> -Secret (Get-Credential)`), out));
}

const RENEWAL_ORDER = ['Waiting for issuance', 'Issued', 'Waiting for CSR', 'Installed', 'Cancelled'];

function renderRequests() {
  return el('div', { class: 'empty' },
    el('p', {}, 'Certificate change requests live in r360 (Remediation 360).'),
    el('p', {}, 'r360 authors, approves, signs and delivers the enrollment script to the target computer. The computer makes the private key in its own TPM and requests the certificate from the provider chosen in the request. c360 then shows the new certificate on the Issued and Allocations pages.'));
}


// What each collector reads. "Computer" on this page is the PC that RAN the collector, not where certificates live:
// with one Docker host, every collector runs there (the c360 container plus one Windows task), so every row shows that host.
const COLLECTOR_READS = {
  adcs: 'AD CS certificate authority: issued certificates (through the lab inventory bridge)', ejbca: 'EJBCA certificate authority, open-source Keyfactor (through the lab inventory bridge)',
  openbao: 'OpenBao certificate authority, open-source fork of HashiCorp Vault (through the lab inventory bridge)', aws: 'AWS Private CA (through the lab inventory bridge)',
  azure: 'Azure Key Vault certificates (through the lab inventory bridge)', kubernetes: 'TLS certificates stored as secrets in a Kubernetes cluster, whichever CA issued them (through the lab inventory bridge)',
  endpoint: 'TLS endpoints: the certificate each server presents (through the lab inventory bridge)',
  luna: 'Thales Luna Cloud HSM partition: keys and stored certificates (cmu, read-only)', ct: 'Certificate Transparency logs for your domains (Cert Spotter): every public certificate',
  file: 'Certificate files in a folder on disk (for example the folder where an ACME client keeps its Let\'s Encrypt certificates)', tlsscan: 'TLS sweep: the certificate each server on the configured networks and ports presents (handshake only)', windows: 'Windows certificate stores and TPM keys of this computer',
  adcsaudit: 'AD CS hardening audit: certificate templates, enrollment rights, PKI objects in Active Directory and the CA\'s relay settings (LDAP and registry reads only)',
  servicenow: 'ServiceNow "Certificate Revocation" requests (one read-only GET; nothing is written)',
  entra: 'Microsoft Entra apps: client secrets, app certificates and SAML signing certificates with expiry (read-only Graph, shared f360-collector)',
  keyvault: 'Azure Key Vault: names and dates of secrets, keys and certificates (list only; values are never read)',
  awscloud: 'AWS: ACM certificates, Secrets Manager secret names and customer-managed KMS keys in the configured regions (read-only IAM user; secret values are never read)',
  gcpcloud: 'Google Cloud: Certificate Manager and load balancer certificates, Secret Manager secret names in the configured projects (read-only service account; secret values are never read)',
  secrets: 'Secret names on this computer: every SecretManagement vault (Get-SecretInfo only) and secret files (path and dates only, never opened)',
  renewal: 'Certificates installed on this computer by a c360 renewal (reported by Request-C360Renewal.ps1), with their TPM keys',
  digicert: 'DigiCert CertCentral: certificates on your issued and revoked orders (read-only Services API, GET only). Built from DigiCert\'s API documentation, not yet tested against a live account',
  sectigo: 'Sectigo Certificate Manager: issued, revoked and expired SSL certificates (read-only SCM REST API, GET only). Built from Sectigo\'s API documentation, not yet tested against a live account',
  detections: 'Detections: hunting rules for certificate, private key and credential abuse in Microsoft Defender advanced hunting, the Entra audit log, AWS CloudTrail and Google Cloud audit logs (read-only)'
};
// Parent groups and display names (collector ids stay as the envelopes name them).
const COLLECTOR_GROUPS = [
  ['Certificate authorities', { adcs: 'AD CS', adcsaudit: 'AD CS hardening audit', ejbca: 'EJBCA', openbao: 'OpenBao' }],
  ['Cloud', { aws: 'AWS Private CA (lab)', awscloud: 'AWS (ACM, Secrets Manager, KMS)', gcpcloud: 'Google Cloud (Certificate Manager, Secret Manager)', azure: 'Azure', entra: 'Microsoft Entra', keyvault: 'Azure Key Vault' }],
  ['HSM', { luna: 'Thales Luna' }],
  ['Platforms', { kubernetes: 'Kubernetes' }],
  // WebTrust = publicly trusted CAs (audited under WebTrust, in browser root stores). c360 sees them through the
  // public CT logs and the Posh-ACME files; Let's Encrypt is the one you use.
  ['WebTrust', { ct: "Let's Encrypt and other public CAs (CT logs)", file: "Let's Encrypt (Posh-ACME files)", digicert: 'DigiCert (CertCentral)', sectigo: 'Sectigo (Certificate Manager)' }],
  ['Discovery', { endpoint: 'Endpoints', tlsscan: 'TLS sweep' }],
  ['Local', { windows: 'Windows', secrets: 'Secrets (vaults, files)' }],
  ['Tickets', { servicenow: 'ServiceNow' }],
  ['Renewals', { renewal: 'c360 renewal' }],
  ['Security operations', { detections: 'Detections (Defender, Entra audit, CloudTrail, Google audit logs)' }]
];
const groupOf = id => COLLECTOR_GROUPS.findIndex(([, m]) => id in m);
const groupRank = id => (groupOf(id) < 0 ? 99 : groupOf(id));
const collectorGroup = id => (groupOf(id) >= 0 ? COLLECTOR_GROUPS[groupOf(id)][0] : 'Other');
const collectorName = id => (groupOf(id) >= 0 ? COLLECTOR_GROUPS[groupOf(id)][1][id] : id);
// Health of one collector run: Problem (it reported errors), Late (no report for over a day), or OK.
const STALE_HOURS = () => window.C360_NEWHIRE?.STALE_HOURS ?? 26;
const collectorHealth = c => (c.errors.length ? 'Problem' : !c.collectedAt || Date.now() - Date.parse(c.collectedAt) > STALE_HOURS() * 3600000 ? 'Late' : 'OK');
const HEALTH_CLASS = { Problem: 'g-bad', Late: 'g-warn', OK: 'g-ok' };
function openCollectorGuide() {
  const d = $('add-collector');
  if (!d) return;
  d.open = true;
  d.scrollIntoView({ behavior: 'smooth', block: 'start' });
  d.querySelector('summary')?.focus({ preventScroll: true });
}
const collectorGuideLink = () => linkButton('Adding a new collector: what to consider', openCollectorGuide);
// Which computers run which collectors here, from the live results (never written into the page text).
function collectorsHere() {
  const byHost = new Map();
  for (const c of state.inv.collectors) { if (!byHost.has(c.host)) byHost.set(c.host, new Set()); byHost.get(c.host).add(collectorName(c.collector)); }
  const hosts = [...byHost.keys()].sort();
  return el('p', { class: 'small' }, hosts.length
    ? `Here, ${state.inv.collectors.length} collector result${state.inv.collectors.length === 1 ? '' : 's'} came from ${hosts.length} computer${hosts.length === 1 ? '' : 's'}: ${hosts.map(h => `${h} (${[...byHost.get(h)].sort().join(', ')})`).join('; ')}.`
    : 'No collector has reported here yet.', ' ', collectorGuideLink());
}
function collectorGuide() {
  const G = window.C360_PAGEGUIDE;
  if (!G) return null;
  return el('details', { class: 'guide add-collector', id: 'add-collector' },
    el('summary', {}, el('span', { class: 'guide-title' }, 'Adding a new collector: what to consider'), el('span', { class: 'small' }, '  Read-only access, credentials, which computer, schedule, inbox format, failures, duplicates, testing')),
    el('div', { class: 'guide-body' },
      el('p', {}, 'Before connecting a new source (a CA, a cloud vault, an HSM, a group of servers), work through these points. Until a collector reads a source, it is invisible on every page of c360.'),
      el('ol', { class: 'guide-index' }, G.COLLECTOR_GUIDE.map(t => el('li', {}, linkButton(t.title, () => document.getElementById(`add-${t.id}`)?.scrollIntoView({ behavior: 'smooth' }))))),
      ...G.COLLECTOR_GUIDE.map(t => el('section', { id: `add-${t.id}`, class: 'guide-topic' }, el('h3', {}, t.title), el('ul', {}, t.points.map(x => el('li', {}, x)))))));
}
// "Run collectors now": one collection in the container now (the same run as the hourly schedule). The host's own
// Windows collector task is not part of it; it keeps its hourly schedule.
function collectNow() {
  const c = state.collect;
  if (!c || c.enabled === false) return el('p', { class: 'small' }, 'Collection in the container is off here (C360_COLLECT_MINUTES is 0), so there is nothing to run now.');
  const btn = el('button', { type: 'button', onclick: () => withBusy(btn, 'Collecting… (the TLS sweep can take a few minutes)', async () => {
    const r = await postJson('/api/collect');
    if (r.skipped) throw new Error('a collection is already running; press Refresh in a few minutes');
    await load();
  }) }, 'Run collectors now');
  const last = c.last;
  return el('div', { class: 'row' }, btn, el('span', { class: 'small' },
    c.running ? ' A collection is running now.' : last ? ` Last run ${new Date(last.finished).toLocaleString()} (${last.reason === 'manual' ? 'by hand' : 'scheduled'}${last.exitCode === 0 ? '' : `, exit code ${last.exitCode}`}).` : ' No collection has finished since c360 started.',
    c.next ? ` Next scheduled run ${new Date(c.next).toLocaleString()}.` : ''));
}
function renderCollectors() {
  const inv = state.inv;
  return el('div', {},
    el('div', { class: 'pad guide-jump' }, collectorsHere(), collectNow()),
    grid('collectors', [...inv.collectors].sort((a, b) => groupRank(a.collector) - groupRank(b.collector) || collectorName(a.collector).localeCompare(collectorName(b.collector))), [
      { key: 'health', label: 'Health', values: c => collectorHealth(c), cell: c => badge(collectorHealth(c), HEALTH_CLASS[collectorHealth(c)]) },
      { key: 'group', label: 'Group', values: c => collectorGroup(c.collector), sort: c => groupRank(c.collector), cell: c => el('strong', {}, collectorGroup(c.collector)) },
      { key: 'collector', label: 'Collector', values: c => collectorName(c.collector), cell: c => el('span', {}, collectorName(c.collector), c.liveTested === false ? el('div', {}, badge('Not tested against a live account', 'g-warn')) : null) },
      { key: 'reads', label: 'What it reads', values: c => COLLECTOR_READS[c.collector] || c.collector, cell: c => el('span', { class: 'small' }, COLLECTOR_READS[c.collector] || '') },
      { key: 'host', label: 'Computer (ran on)', values: c => c.host },
      { key: 'when', label: 'Collected', values: c => new Date(c.collectedAt).toLocaleString(), sort: c => c.collectedAt },
      { key: 'certs', label: 'Certificates', values: c => c.certificates, sort: c => c.certificates, num: true },
      { key: 'keys', label: 'Keys', values: c => c.keys, sort: c => c.keys, num: true },
      { key: 'requests', label: 'Tickets', values: c => c.requests ?? '', sort: c => c.requests ?? -1, num: true },
      { key: 'credentials', label: 'App credentials', values: c => (c.credentials === undefined ? '' : `${c.credentials}${c.sample ? ' (sample)' : ''}`), sort: c => c.credentials ?? -1, num: true },
      { key: 'secrets', label: 'Secret names', values: c => c.secrets ?? '', sort: c => c.secrets ?? -1, num: true },
      { key: 'errors', label: 'Problems', values: c => (c.errors.length ? c.errors : ['none']), cell: c => el('span', { class: 'small' }, c.errors.join(' | ')) }
    ], null, 'No collectors match.'),
    inv.rejected?.length ? el('div', { class: 'empty' }, `Rejected inbox files: ${inv.rejected.map(r => `${r.file} (${r.problems.join('; ')})`).join(', ')}`) : null,
    el('div', { class: 'pad' }, collectorGuide()));
}

// ---- "About this page": the explanation at the top of every page (content in pageguide.js) ----
// Open by default; closing it is remembered per page in this browser (and for this visit if storage is blocked).
const GUIDE_CLOSED_KEY = 'c360.guide.closed';
let guideClosed = null;
function guideClosedSet() {
  if (!guideClosed) { try { const v = JSON.parse(localStorage.getItem(GUIDE_CLOSED_KEY) || '[]'); guideClosed = new Set(Array.isArray(v) ? v : []); } catch { guideClosed = new Set(); } }
  return guideClosed;
}
// Extra detail inside a page's guide: this site's live discovery settings; the jump to the new-collector guide.
const GUIDE_EXTRA = { discovery: () => discoveryHowTo(), collectors: () => el('p', {}, 'Planning to connect a new source? ', collectorGuideLink()) };
function pageGuide(tab) {
  const g = window.C360_PAGEGUIDE?.PAGES?.[tab];
  if (!g) return null;
  const ctx = { hostName: state.hostName, publicMaxDaysNow: state.inv.summary.posture?.publicMaxDaysNow };
  const val = v => (typeof v === 'function' ? v(ctx) : v);
  const d = el('details', { class: 'guide', id: `guide-${tab}` });
  d.open = !guideClosedSet().has(tab);
  d.addEventListener('toggle', () => {
    const set = guideClosedSet();
    if (d.open) set.delete(tab); else set.add(tab);
    try { localStorage.setItem(GUIDE_CLOSED_KEY, JSON.stringify([...set])); } catch { /* storage unavailable: remembered for this visit */ }
  });
  d.append(el('summary', {}, el('span', { class: 'guide-title' }, 'About this page'), el('span', { class: 'small' }, '  What you are looking at, how to use it, examples, and why it is here')),
    el('div', { class: 'guide-body' },
      el('h2', {}, 'What you are looking at'), el('p', {}, val(g.what)),
      el('h2', {}, 'How to use it'), el('ol', {}, g.use.map(u => el('li', {}, val(u)))),
      el('h2', {}, 'Examples'), el('ul', {}, g.examples.map(x => el('li', {}, val(x)))),
      el('h2', {}, 'Why this page is here'), el('p', {}, val(g.why)),
      GUIDE_EXTRA[tab]?.() ?? null));
  return d;
}

function detail(title, pairs, extra = []) {
  const a = $('detail');
  a.hidden = false;
  a.replaceChildren(el('h2', {}, title), el('dl', {}, pairs.filter(([, v]) => v !== null && v !== undefined && v !== '')
    .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])), ...extra.filter(Boolean));
}

function showCert(c) {
  const key = c.keyId ? state.inv.keys.find(k => k.id === c.keyId) : null;
  detail(c.commonName || c.subject || 'Certificate', [
    ['Status', badge(c.status, `s-${c.status}`)], ['Provider', c.provider], ['Renewal', c.renewal],
    ['Posture', c.posture ? el('div', {}, badge(c.posture.grade.toUpperCase(), `g-${c.posture.grade}`), ...c.posture.findings.map(f => el('div', { class: 'small' }, `${f.check}: ${f.detail}`))) : null],
    ['Signature hash', c.signatureHash],
    ['Replaced by', c.replacedBy ? linkButton('newer certificate with the same name', () => showCert(state.inv.certificates.find(x => x.id === c.replacedBy))) : null], ['Subject', c.subject], ['DNS names', (c.dnsNames || []).join(', ')],
    ['Issuer', c.issuer], ['Serial', c.serial], ['Valid from', day(c.notBefore)], ['Expires', `${day(c.notAfter)} (${c.daysRemaining} days)`],
    ['Key algorithm', c.keyAlgorithm], ['SHA-256', c.sha256], ['SHA-1', c.sha1], ['Public key hash', c.spkiSha256],
    ['Key', key ? linkButton(`${key.label || key.id} (${key.protection})`, () => showKey(key)) : 'not seen by any key collector'],
    ['Installed at', c.allocations.length ? el('div', {}, c.allocations.map(a => el('div', {}, `${a.host}: ${a.location || a.collector}`))) : 'not found on any computer'],
    ['All sightings', el('div', {}, c.observations.map(o => el('div', {}, `${o.collector} on ${o.host}: ${o.location || ''}${o.status ? ` [${o.status}]` : ''}`)))]
  ], [c.hasDer ? el('p', {}, el('a', { href: `/api/certificates/${encodeURIComponent(c.id)}/pem` }, 'Download PEM'), '   ',
    linkButton('Test this certificate', () => { state.test = { ...state.test, certId: c.id, result: null }; go('certtest'); })) : null,
    c.isCA ? null : renewForm(c)]);
}

function showKey(k) {
  const certs = state.inv.certificates.filter(c => k.certificateIds.includes(c.id));
  detail(k.label || 'Key', [
    ['Protection', badge(k.protection, `p-${k.protection}`)], ['Store', k.store], ['Algorithm', k.algorithm],
    ['Exportable', k.extractable === null ? 'unknown' : k.extractable ? 'yes' : 'no'], ['Public key hash', k.spkiSha256],
    ['Attributes', Object.keys(k.attributes || {}).length ? Object.entries(k.attributes).map(([a, v]) => `${a}=${v}`).join(', ') : null],
    ['Objects', Object.keys(k.objects || {}).length ? Object.entries(k.objects).map(([a, v]) => `${a}: ${v}`).join(', ') : null],
    ['Certificates', certs.length ? el('div', {}, certs.map(c => el('div', {}, linkButton(`${c.commonName || c.subject} (expires ${day(c.notAfter)})`, () => showCert(c))))) : 'none']
  ]);
}

const ADCS_TABS = ['adcs', 'adcsissued', 'adcshealth', 'adcsfindings', 'adcstargets', 'detections', 'risk', 'pqc'];
const INVENTORY_TABS = ['expiry', 'posture', 'discovery', 'secrets', 'detections', 'adcs', 'adcsissued', 'adcshealth', 'adcsfindings', 'adcstargets', 'risk', 'pqc', 'issued', 'hsm', 'allocations', 'collectors', 'revocations', 'renewals'];
function render() {
  if (!state.inv) return;
  document.querySelectorAll('.side [data-tab]').forEach(b => { if (b.dataset.tab === state.tab) { b.setAttribute('aria-current', 'page'); $('page-title').textContent = b.textContent; } else b.removeAttribute('aria-current'); });
  const t = state.tab, certTab = t === 'issued' || t === 'allocations' || t === 'expiry' || t === 'posture', inventoryTab = INVENTORY_TABS.includes(t);
  $('tiles').hidden = $('filters').hidden = !inventoryTab;
  if (t === 'expiry') expiryTiles(); else if (t === 'posture') postureTiles(); else if (t === 'discovery') discoveryTiles(); else if (t === 'revocations') revocationTiles(); else if (t === 'renewals') renewalTiles(); else if (t === 'secrets') secretsTiles(); else if (t === 'adcs') adcsTiles(); else if (t === 'adcsissued') adcsIssuedTiles(); else if (t === 'adcshealth') adcsHealthTiles(); else if (t === 'adcsfindings') adcsFindingsTiles(); else if (t === 'adcstargets') adcsTargetsTiles(); else if (t === 'detections') detectionTiles(); else if (t === 'risk') riskTiles(); else if (t === 'pqc') pqcTiles(); else if (inventoryTab) tiles();
  $('showDone').closest('.check').hidden = t !== 'expiry';
  $('sharedOnly').closest('.check').hidden = t !== 'allocations';
  $('status').disabled = $('hideCa').disabled = $('hidePlatform').disabled = $('source').disabled = !certTab;
  $('hsmStore').hidden = t !== 'hsm';
  for (const id of ['source', 'status']) $(id).hidden = t === 'secrets' || ADCS_TABS.includes(t);
  for (const id of ['hideCa', 'hidePlatform']) $(id).closest('.check').hidden = t === 'secrets' || ADCS_TABS.includes(t);
  const pages = { newhire: renderNewHire, start: renderStart, setup: renderSetup, feedback: renderFeedback, expiry: renderExpiry, posture: renderPosture, discovery: renderDiscovery, secrets: renderSecrets, adcs: renderAdcs, adcsissued: renderAdcsIssued, adcshealth: renderAdcsHealth, adcsfindings: renderAdcsFindings, adcstargets: renderAdcsTargets, detections: renderDetections, risk: renderRisk, pqc: renderPqc, issued: renderIssued, hsm: renderHsm, allocations: renderAllocations, requests: renderRequests, revocations: renderRevocations, renewals: renderRenewals, collectors: renderCollectors, certtest: renderCertTest, issuertest: renderIssuerTest, troubleshooting: renderTroubleshooting, pqcplan: renderPqcPlan };
  if ($('guide').dataset.tab !== t || state.guideStale) { $('guide').replaceChildren(pageGuide(t) || ''); $('guide').dataset.tab = t; state.guideStale = false; }
  $('view').replaceChildren(pages[t]());
}
// Pages live in the URL (#expiry, #certtest ...), so Back, refresh and shared links open the same page (360 standard).
// #entra was the Entra apps page; it is now part of Secrets, so old links and bookmarks still land there.
const TAB_ALIASES = { entra: 'secrets' };
const tabFromHash = () => { const raw = decodeURIComponent(location.hash.replace(/^#\/?/, '').split(/[/?]/)[0]); const t = TAB_ALIASES[raw] || raw; return document.querySelector(`.side [data-tab="${CSS.escape(t)}"]`) ? t : null; };
function go(tab) {
  state.tab = tab; $('detail').hidden = true; render();
  if (tabFromHash() !== tab) history.pushState(null, '', `#${tab}`);
}
state.tab = tabFromHash() || state.tab;
window.addEventListener('hashchange', () => { const t = tabFromHash(); if (t && t !== state.tab) go(t); });
window.addEventListener('popstate', () => { const t = tabFromHash(); if (t && t !== state.tab) go(t); });
['q', 'source', 'status', 'hideCa', 'hidePlatform', 'sharedOnly', 'showDone', 'hsmStore'].forEach(id => $(id).addEventListener('input', render));
$('refresh').addEventListener('click', e => withBusy(e.currentTarget, 'Refreshing…', load));
load().catch(err => { $('view').replaceChildren(el('div', { class: 'empty' }, `Could not load inventory: ${err.message}`)); });

// ---------------- New hire (the start page) ----------------
// For someone just handed certificate management: what needs them today (live), what they now own, a first-week plan,
// what people will ask, the words they will hear, and what c360 does not do. Content and the live checks: newhire.js.
const NEWHIRE_DONE_KEY = 'c360.newhire.done';
function newhireDone() { try { const v = JSON.parse(localStorage.getItem(NEWHIRE_DONE_KEY) || '[]'); return new Set(Array.isArray(v) ? v : []); } catch { return new Set(); } }
function saveNewhireDone(set) { try { localStorage.setItem(NEWHIRE_DONE_KEY, JSON.stringify([...set])); } catch { /* storage unavailable: ticks last for this visit */ } }
function openLink(l) {
  return el('button', { type: 'button', onclick: () => { if (l.band !== undefined) state.band = l.band; go(l.tab); } }, l.label);
}
const pageLinks = links => links.flatMap((l, i) => [i ? ', ' : '', linkButton(l.label, () => { if (l.band !== undefined) state.band = l.band; go(l.tab); })]);
function renderNewHire() {
  const N = window.C360_NEWHIRE;
  if (!N) return el('div', { class: 'empty' }, 'New hire content did not load (newhire.js).');
  const items = N.today(state.inv, state.renewals || []);
  const open = items.filter(i => i.grade !== 'ok'), done = newhireDone();
  const section = (id, title, ...kids) => el('section', { class: 'nh-section', id: `nh-${id}`, 'aria-labelledby': `nh-${id}-h` }, el('h2', { id: `nh-${id}-h` }, title), ...kids);
  const week = el('ol', { class: 'nh-week' }, N.WEEK.map(w => {
    const box = el('input', { type: 'checkbox', id: `nh-w-${w.id}` });
    box.checked = done.has(w.id);
    box.addEventListener('change', () => { const d = newhireDone(); if (box.checked) d.add(w.id); else d.delete(w.id); saveNewhireDone(d); li.classList.toggle('nh-done', box.checked); });
    const li = el('li', { class: done.has(w.id) ? 'nh-done' : '' },
      el('div', { class: 'nh-week-head' }, box, el('label', { for: `nh-w-${w.id}` }, el('span', { class: 'small' }, `${w.day}  `), el('strong', {}, w.title))),
      el('p', {}, w.text), el('div', {}, openLink(w.link)));
    return li;
  }));
  return el('div', { class: 'pad nh' },
    el('div', { class: 'nh-hero' },
      el('h2', {}, 'You own certificate management. Start here.'),
      ...N.INTRO.map(t => el('p', {}, t)),
      el('p', { class: 'small' }, 'This page is the map: what needs you today, what the job is, a plan for your first week, and where in c360 each part lives. Every page in the menu is read-only to look at.')),
    section('today', 'What needs you today',
      el('p', { class: 'small' }, open.length ? `${open.length} of ${items.length} things need attention, most urgent first. Each button opens the page that shows the detail.` : 'Nothing needs you right now. Keep the daily habit: Collectors, then Expiry.'),
      el('ul', { class: 'nh-today' }, [...open, ...items.filter(i => i.grade === 'ok')].map(i => el('li', { class: `nh-item nh-${i.grade}` },
        el('span', { class: `nh-n g-${i.grade === 'ok' ? 'ok' : i.grade === 'bad' ? 'bad' : 'warn'}` }, i.grade === 'ok' ? '\u2713' : String(i.n)),
        el('div', {}, el('strong', {}, i.title), el('div', { class: 'small' }, i.say)),
        openLink(i.link))))),
    section('estate', 'What you are responsible for',
      el('ul', { class: 'nh-estate' }, N.estate(state.inv).map(f => el('li', {}, f.text, ' ', linkButton(f.link.label, () => go(f.link.tab)))))),
    section('own', 'The job, and where each part lives in c360',
      el('div', { class: 'table-wrap' }, el('table', { class: 'nh-table' },
        el('thead', {}, el('tr', {}, el('th', {}, 'What you own'), el('th', {}, 'Why it matters'), el('th', {}, 'Where in c360'), el('th', {}, 'How often'))),
        el('tbody', {}, N.OWN.map(o => el('tr', {}, el('td', {}, el('strong', {}, o.job)), el('td', { class: 'small' }, o.why), el('td', {}, pageLinks(o.where)), el('td', { class: 'small' }, o.when))))))),
    section('week', 'Your first week',
      el('p', { class: 'small' }, 'In this order: the inventory has to be complete before its numbers mean anything, and outages come before tidying up. Tick each step when it is done; the ticks are kept in this browser.'),
      week),
    section('asks', 'When someone comes to you',
      el('dl', { class: 'nh-asks' }, N.ASKS.flatMap(a => [el('dt', {}, a.ask), el('dd', {}, el('p', {}, a.answer), el('div', { class: 'small' }, 'Go to: ', pageLinks(a.links)))]))),
    section('terms', 'Words you will hear',
      el('dl', { class: 'nh-terms' }, N.TERMS.flatMap(t => [el('dt', {}, t.term), el('dd', {}, t.means, ' ', el('span', { class: 'small' }, 'In c360: ', pageLinks(t.where)))]))),
    section('limits', 'What c360 does not do for you',
      el('ul', {}, N.LIMITS.map(l => el('li', {}, l)))));
}

// ---------------- Tests ----------------
const STATUS_LABEL = { pass: 'PASS', warn: 'WARN', fail: 'FAIL', info: 'INFO' };
const stBadge = st => badge(STATUS_LABEL[st] || st, `st-${st}`);
async function postJson(url, body) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'X-C360-Request': '1' }, body: JSON.stringify(body || {}) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}
function checkList(checks) {
  return el('ul', { class: 'checks' }, checks.map(c => el('li', {},
    el('span', {}, stBadge(c.status)), el('span', { class: 'nm' }, c.name, c.ms !== undefined ? el('span', { class: 'small' }, `  ${c.ms} ms`) : null),
    c.detail ? el('span', { class: 'dt' }, c.detail) : null,
    c.group ? el('details', {}, el('summary', {}, 'Show checks'), checkList(c.group)) : null)));
}
// navigator.clipboard exists only in a secure context (https or localhost). Opened over the LAN as plain http (for
// example http://c360.example.test:3360 from another PC) it is undefined, so fall back to a hidden textarea + execCommand.
function copyText(text) {
  if (window.isSecureContext && navigator.clipboard?.writeText) return navigator.clipboard.writeText(text).then(() => true, () => legacyCopy(text));
  return Promise.resolve(legacyCopy(text));
}
function legacyCopy(text) {
  const ta = el('textarea', { readonly: '', 'aria-hidden': 'true', class: 'copybuf' });
  ta.value = text;
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.remove();
  return ok;
}
function copyButton(text) {
  return el('button', { type: 'button', onclick: async e => {
    e.stopPropagation();
    const b = e.currentTarget, ok = await copyText(text);
    b.textContent = ok ? 'Copied' : 'Select the text and press Ctrl+C';
    setTimeout(() => { b.textContent = 'Copy'; }, 3000);
  } }, 'Copy');
}
let scriptsCache = null;
async function scripts() { if (!scriptsCache) scriptsCache = await (await fetch('/api/tests/scripts')).json(); return scriptsCache; }

function renderCertTest() {
  const t = state.test;
  const wrap = el('div', { class: 'pad' }, el('h2', {}, 'Pick a certificate and a test script'));
  const testable = state.inv.certificates.filter(c => c.hasDer);
  const search = el('input', { type: 'search', placeholder: `Search ${testable.length} certificates that have full DER`, value: t.q, 'aria-label': 'Search certificates' });
  const picker = el('div', { class: 'picker' });
  const fill = () => {
    const q = search.value.trim().toLowerCase();
    t.q = search.value;
    const rows = testable.filter(c => !q || [c.commonName, c.subject, c.issuer, ...(c.dnsNames || [])].join(' ').toLowerCase().includes(q)).slice(0, 100);
    picker.replaceChildren(...rows.map(c => el('button', { type: 'button', class: c.id === t.certId ? 'sel' : '', 'aria-pressed': String(c.id === t.certId), onclick: () => { t.certId = c.id; t.result = null; render(); } },
      badge(c.status, `s-${c.status}`), ` ${c.commonName || c.subject} `, el('span', { class: 'small' }, `${c.provider || c.issuerCommonName || ''} · ${c.sources.join(', ')} · expires ${day(c.notAfter)}`))));
    if (!rows.length) picker.append(el('div', { class: 'small' }, 'No match.'));
  };
  search.addEventListener('input', fill);
  fill();
  const sel = el('select', { 'aria-label': 'Test script' });
  scripts().then(s => { sel.replaceChildren(...s.scripts.map(x => el('option', { value: x.id }, x.name))); sel.value = t.script;
    hb.textContent = s.hostRunner.lastSeen ? `${state.hostName} host runner last ran ${new Date(s.hostRunner.lastSeen).toLocaleString()}` : `${state.hostName} host runner has not run yet (scheduled task "c360 host tests")`; });
  sel.addEventListener('change', () => { t.script = sel.value; });
  const hb = el('span', { class: 'small' });
  const cert = testable.find(c => c.id === t.certId);
  const run = el('button', { type: 'button', onclick: async () => {
    if (!cert) return;
    t.running = true; t.result = null; render();
    const stop = track('Testing certificate…');
    try { t.result = await postJson(`/api/tests/certificate/${encodeURIComponent(cert.id)}`, { script: t.script }); }
    catch (err) { t.result = { error: err.message }; }
    stop(); t.running = false; render();
    if (t.result?.host?.id) pollHost(t.result.host.id);
  } }, 'Run test');
  if (t.running) markBusy(run, 'Testing certificate…'); else if (!cert) run.disabled = true;
  wrap.append(search, picker, el('div', { class: 'row' }, el('strong', {}, cert ? (cert.commonName || cert.subject) : 'No certificate picked'), sel, run, hb));
  const r = t.result;
  if (r?.error) wrap.append(el('div', { class: 'empty' }, r.error));
  if (r && !r.error) {
    wrap.append(el('h3', {}, `Results: ${r.scriptName}`), el('p', { class: 'small' }, `Ran in the ${r.ranOn} at ${new Date(r.ranAt).toLocaleString()}`), checkList(r.checks));
    if (r.host) wrap.append(el('h3', {}, `Windows checks on ${state.hostName}`), el('div', { id: 'hostResult' }, hostView(r.hostResult || { state: 'queued' })));
    wrap.append(el('h3', {}, 'Certificate properties'), el('dl', { class: 'props' }, Object.entries(r.properties).filter(([, v]) => v).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));
    wrap.append(el('h3', {}, 'PowerShell: run these yourself on any Windows PC'), ...r.commands.map(c => el('div', { class: 'cmd' }, el('div', { class: 'lbl' }, el('span', {}, c.label), copyButton(c.cmd)), el('pre', {}, c.cmd))));
  }
  return wrap;
}
function hostView(h) {
  if (h.state !== 'done') return el('p', { class: 'small busy-text' }, `Queued. The ${state.hostName} host runner picks it up within 2 minutes...`);
  return el('div', {}, el('p', { class: 'small' }, `Ran on ${h.ranOn} as ${h.ranAs} at ${new Date(h.ranAt).toLocaleString()}`), checkList(h.checks),
    h.certutil ? el('details', {}, el('summary', {}, 'certutil -verify -urlfetch output'), el('pre', {}, h.certutil)) : null);
}
async function pollHost(id) {
  for (let i = 0; i < 40; i++) {
    await new Promise(r => setTimeout(r, 5000));
    const h = await (await fetch(`/api/tests/host/${id}`)).json().catch(() => null);
    if (!h || state.test.result?.host?.id !== id) return;
    if (h.state === 'done') { state.test.result.hostResult = h; if (state.tab === 'certtest') render(); return; }
  }
}

const ISSUERS = [['adcs', 'Test AD CS', 'Validates live AD CS-issued certificates end to end: CRL and delta CRL freshness and signature, AIA issuer download, OCSP, chain to the root.'],
  ['openbao', 'Test OpenBao', 'Health and seal status, CA certificate expiry, CRL freshness and signature, ACME availability.'],
  ['letsencrypt', "Test Let's Encrypt", 'ACME directories (production and staging), renewal window (ARI) for each of your certificates, CRL and chain.']];
function renderIssuerTest() {
  const wrap = el('div', { class: 'pad' }, el('h2', {}, 'Run a test against one issuer'));
  wrap.append(el('div', { class: 'buttons' }, ISSUERS.map(([k, label]) => {
    const b = el('button', { type: 'button', onclick: () => runIssuer(k) }, label);
    if (state.issuer[k]?.running) markBusy(b, `${label.replace(/^Test /, 'Testing ')}…`);
    return b;
  })));
  for (const [k, label, what] of ISSUERS) {
    const r = state.issuer[k];
    wrap.append(el('h3', {}, label, r?.status ? '  ' : null, r?.status ? stBadge(r.status) : null), el('p', { class: 'small' }, what));
    if (r?.error) wrap.append(el('div', { class: 'empty' }, r.error));
    if (r?.checks) wrap.append(el('p', { class: 'small' }, `Ran at ${new Date(r.ranAt).toLocaleString()}`), checkList(r.checks));
  }
  return wrap;
}
async function runIssuer(k) {
  if (state.issuer[k]?.running) return;
  const label = ISSUERS.find(i => i[0] === k)?.[1] || 'issuer';
  state.issuer[k] = { running: true }; render();
  const stop = track(`${label.replace(/^Test /, 'Testing ')}…`);
  try { state.issuer[k] = await postJson(`/api/tests/issuer/${k}`); } catch (err) { state.issuer[k] = { error: err.message }; }
  stop(); render();
}

// ---- Tests > Troubleshooting: top 10 PKI troubleshooting steps (content in troubleshooting.js) ----
function troubleRun(r) {
  return el('button', { type: 'button', onclick: () => {
    if (r.script) { state.test.script = r.script; state.test.result = null; }
    go(r.tab);
    if (r.issuer) runIssuer(r.issuer);
  } }, r.label);
}
function troubleTable(checks, stepOf) {
  return el('table', { class: 'trouble' },
    el('thead', {}, el('tr', {}, el('th', {}, 'Check that failed'), el('th', {}, 'Result'), el('th', {}, 'What to do'))),
    el('tbody', {}, checks.map(c => el('tr', {}, el('td', {}, el('strong', {}, c.check), stepOf ? el('div', { class: 'small' }, stepOf(c)) : null),
      el('td', { class: 'small' }, c.result), el('td', {}, c.fix)))));
}
const troubleCommands = cmds => (cmds || []).map(c => el('div', { class: 'cmd' }, el('div', { class: 'lbl' }, el('span', { class: 'small' }, c.label), copyButton(c.cmd)), el('pre', {}, c.cmd)));
function renderTroubleshooting() {
  const T = window.C360_TROUBLESHOOTING;
  if (!T) return el('div', { class: 'empty' }, 'Troubleshooting content did not load (troubleshooting.js).');
  const wrap = el('div', { class: 'pad trouble-doc' }, el('h2', {}, 'Top 10 PKI certificate troubleshooting steps'),
    el('p', { class: 'small' }, 'Every test here is read-only. The fixes are changes you make yourself on the CA, the server or the client; c360 does not make them.'));
  const index = el('ol', { class: 'trouble-index' }, T.STEPS.map((s, i) => el('li', {}, linkButton(s.title, () => document.getElementById(`trouble-${s.id}`)?.scrollIntoView({ behavior: 'smooth' })),
    el('span', { class: 'small' }, s.checks.length ? `  ${[...new Set(s.checks.map(c => c.check))].join(', ')}` : '  no automated check yet'))));
  wrap.append(index);
  T.STEPS.forEach((s, i) => {
    wrap.append(el('section', { id: `trouble-${s.id}`, class: 'trouble-step' },
      el('h3', {}, `${i + 1}. ${s.title}`), el('p', {}, s.why),
      s.run?.length ? el('div', { class: 'row' }, el('span', { class: 'small' }, 'Automation:'), s.run.map(troubleRun)) : null,
      s.gap ? el('p', { class: 'small s-Expiring' }, s.gap) : null,
      s.checks.length ? troubleTable(s.checks) : null,
      s.fix ? el('p', {}, s.fix) : null,
      ...troubleCommands(s.commands)));
  });
  wrap.append(el('h2', { class: 'trouble-gap' }, 'When an issuer test fails'),
    el('p', { class: 'small' }, 'Tests > Issuer tests runs these from the c360 container. A "Validate" line wraps a full certificate test of a real certificate from that issuer; open "Show checks" and use the steps above.'));
  for (const s of T.ISSUERS) {
    wrap.append(el('section', { class: 'trouble-step' }, el('h3', {}, s.title),
      el('div', { class: 'row' }, el('span', { class: 'small' }, 'Automation:'), troubleRun({ tab: 'issuertest', issuer: s.issuer, label: `Run ${s.title}` })),
      troubleTable(s.checks), ...troubleCommands(s.commands)));
  }
  wrap.append(el('h2', { class: 'trouble-gap' }, 'Not automated yet'), el('ul', {}, T.GAPS.map(g => el('li', {}, g))));
  return wrap;
}

// ---- Hardening > Why not convert a CA to PQC (content in pqcplan.js; the CA table is live from AD CS health) ----
function pqcPlanCas(P) {
  const forests = state.inv.adcs?.health?.forests || [];
  const seen = new Set(), rows = [];
  for (const f of forests) for (const n of f.hierarchy || []) if (!seen.has(n.thumbprint)) { seen.add(n.thumbprint); rows.push({ ...n, forest: f.forest }); }
  if (!rows.length) return el('p', { class: 'small' }, 'No AD CS data yet: add an AD CS target (Hardening > AD CS targets) to see your CAs here.');
  const many = new Set(rows.map(r => r.forest)).size > 1;
  return el('table', { class: 'nh-table' },
    el('thead', {}, el('tr', {}, el('th', {}, 'CA'), many ? el('th', {}, 'Forest') : null, el('th', {}, 'Role'), el('th', {}, 'Key'), el('th', {}, 'Signature'), el('th', {}, 'Valid to'), el('th', {}, 'Can it go PQC?'))),
    el('tbody', {}, rows.map(n => { const v = P.verdict(n);
      return el('tr', {}, el('td', {}, linkButton(n.name, () => showCaNode(n))), many ? el('td', { class: 'small' }, n.forest) : null,
        el('td', { class: 'small' }, n.role === 'root' ? (n.offline ? 'Offline root' : 'Root') : n.role === 'issuing' ? 'Issuing CA' : 'Intermediate'),
        el('td', { class: 'small' }, `${n.keyAlgorithm || ''} ${n.keySize || ''}`.trim() || 'unknown'), el('td', { class: 'small' }, n.signatureAlgorithm || ''),
        el('td', { class: 'small' }, n.notAfter ? day(n.notAfter) : ''),
        el('td', {}, badge(v === 'pqc' ? 'PQC' : v === 'classical' ? 'Classical' : 'Unknown', v === 'pqc' ? 'g-ok' : v === 'classical' ? 'g-warn' : ''), ' ', el('span', { class: 'small' }, P.VERDICTS[v])));
    })));
}
// ---------------- Feature requests ----------------
// Owner, 2026-12-04: the Feature requests page in every 360 app. c360's sign-in is an ID token only, so it has no token
// for the change-request service's API. This page opens that service's own Feature requests page (Remediation 360,
// #feedback/<app name>) with Certificates 360 chosen. Anyone signed in there files a feature request or bug report as a
// change request with their own sign-in: no role and no PIM activation. If it is not running, the new tab can't connect
// and nothing typed is lost, because nothing has been typed yet.
const FEEDBACK_URL = 'http://localhost:3660/#feedback/Certificates%20360';
function renderFeedback() {
  return el('div', { class: 'pad trouble-doc' },
    el('h2', {}, 'Ask for a feature or report a bug'),
    el('p', {}, 'Feature requests and bug reports for Certificates 360 are filed as change requests in Remediation 360 (r360), the same as for every other 360 app. Anyone signed in can file one: no role and no PIM activation. The ticket is filed with your own sign-in, so it shows who asked.'),
    el('p', {}, el('a', { class: 'btn primary', id: 'feedback-open', href: FEEDBACK_URL, target: '_blank', rel: 'noopener' }, 'Open the ticket form in r360')),
    el('p', { class: 'small' }, 'It opens in a new tab with Certificates 360 already chosen. If r360 asks you to sign in, use your work account; you come back to the form. What you type there is kept in that browser until it is filed. If the tab says it can\'t connect, r360 is not running on this computer: start it and try again.'));
}

function renderPqcPlan() {
  const P = window.C360_PQCPLAN;
  if (!P) return el('div', { class: 'empty' }, 'Page content did not load (pqcplan.js).');
  const ext = s => el('a', { href: s, target: '_blank', rel: 'noopener noreferrer' }, 'Source');
  const wrap = el('div', { class: 'pad trouble-doc' }, el('h2', {}, 'Why can\'t we just switch our existing CA to post-quantum?'),
    el('p', {}, P.SUMMARY),
    el('h2', { class: 'trouble-gap' }, 'Your CAs today'), pqcPlanCas(P),
    el('h2', { class: 'trouble-gap' }, 'Why the existing CA cannot be converted'));
  P.REASONS.forEach((r, i) => wrap.append(el('section', { id: `pqcplan-${r.id}`, class: 'trouble-step' },
    el('h3', {}, `${i + 1}. ${r.title}`), el('p', {}, r.why), el('p', {}, el('strong', {}, 'What it means: '), r.result), el('p', { class: 'small' }, ext(r.source)))));
  wrap.append(el('h2', { class: 'trouble-gap' }, 'The options'),
    el('table', { class: 'trouble' }, el('thead', {}, el('tr', {}, el('th', {}, 'Option'), el('th', {}, 'Verdict'), el('th', {}, 'Why'))),
      el('tbody', {}, P.OPTIONS.map(o => el('tr', {}, el('td', {}, el('strong', {}, o.option)), el('td', {}, badge(o.verdict, o.verdict === 'Recommended' ? 'g-ok' : o.verdict === 'Not possible' || o.verdict === 'Do not' ? 'g-bad' : 'g-warn')), el('td', { class: 'small' }, o.note))))),
    el('h2', { class: 'trouble-gap' }, 'The plan that works: two hierarchies side by side'),
    el('ol', {}, P.PLAN.map(s => el('li', {}, s))),
    el('p', {}, 'Follow the move on ', linkButton('PQC readiness', () => go('pqc')), ' and the CA certificates on ', linkButton('CA hierarchy and health', () => go('adcshealth')), '.'),
    el('h2', { class: 'trouble-gap' }, 'Sources'),
    el('ul', {}, P.SOURCES.map(s => el('li', {}, el('a', { href: s.url, target: '_blank', rel: 'noopener noreferrer' }, s.label)))));
  return wrap;
}
