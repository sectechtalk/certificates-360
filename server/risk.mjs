// Risk trend and audit evidence across c360: one risk register for everything c360 finds (AD CS findings from the
// tracker, certificate posture, certificate expiry and Detections alerts), a point per day of open risk by area and
// severity, time to closure measured against a fix-by target per severity, and a hashed SOC 2 evidence pack.
// Read-only like the rest of c360: it reads c360's own state and changes nothing on a CA, a certificate or a source.
// Certificate items are tracked here (first seen, closed when the inventory no longer shows the problem); AD CS items
// keep their own lifecycle in the findings tracker and Detections alerts in the detections store.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { toCsv } from './adcs-tracker.mjs';

export const SEV = ['critical', 'high', 'medium', 'low'];
// Weight of one open item in the risk score, and the days allowed to close it (common vulnerability management targets).
export const WEIGHT = { critical: 10, high: 5, medium: 2, low: 1 };
export const FIX_BY_DAYS = { critical: 7, high: 30, medium: 90, low: 180 };
export const AREAS = ['AD CS', 'Certificate posture', 'Certificate expiry', 'Detections'];
export const AGE_BANDS = [['0-7 days', 0, 7], ['8-30 days', 8, 30], ['31-90 days', 31, 90], ['Over 90 days', 91, Infinity]];
const DAY = 86400000;
const OPEN = new Set(['Open', 'In progress']);
const CLOSED = new Set(['Fixed', 'False positive']);
export const isOpen = i => OPEN.has(i.status);

const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
function writeJson(file, value) { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(`${file}.tmp`, JSON.stringify(value)); renameSync(`${file}.tmp`, file); }
const sha256 = s => createHash('sha256').update(s).digest('hex');
const days = (a, b) => (Date.parse(b) - Date.parse(a)) / DAY;
const round1 = n => Math.round(n * 10) / 10;
const median = list => { if (!list.length) return null; const s = [...list].sort((a, b) => a - b); return round1(s[Math.floor(s.length / 2)]); };
const sevOf = s => (SEV.includes(s) ? s : 'low');
const emptyCounts = () => Object.fromEntries(SEV.map(s => [s, 0]));

// ---- The items, from each source, in one shape: { id, area, severity, title, object, status, firstSeen, closedAt } ----
// Certificate posture and expiry: the worst warn/bad finding per certificate and check. Expired and still installed is
// critical, other "bad" grades high, "warn" medium; "info" notes are not risks.
export function certificateRisks(inv) {
  const out = new Map();
  for (const c of inv?.certificates || []) {
    for (const f of c.posture?.findings || []) {
      if (f.sev !== 'bad' && f.sev !== 'warn') continue;
      const expiry = f.check === 'Expiry';
      const severity = expiry && c.daysRemaining < 0 ? 'critical' : f.sev === 'bad' ? 'high' : 'medium';
      const id = `cert|${c.id}|${f.check}`;
      const cur = out.get(id);
      if (cur && SEV.indexOf(cur.severity) <= SEV.indexOf(severity)) continue;
      out.set(id, { id, area: expiry ? 'Certificate expiry' : 'Certificate posture', severity, check: f.check, title: f.detail,
        object: c.commonName || c.subject || c.id, certificateId: c.id, provider: c.provider || null });
    }
  }
  return [...out.values()];
}

// AD CS findings tracker items (server/adcs-tracker.mjs) keep their status, owner and verified close.
export function adcsRisks(tracker) {
  return (tracker?.items || []).map(i => ({ id: `adcs|${i.id}`, area: 'AD CS', severity: sevOf(i.severity), check: i.check, title: i.title, object: i.object || i.forest || '',
    status: i.status, owner: i.owner || null, firstSeen: i.firstSeen, closedAt: i.status === 'Fixed' ? i.closedAt : null, closedBy: i.status === 'Fixed' ? i.closedBy : null, note: i.note || '', fix: i.fix || '' }));
}

// Detections alerts (server/detections.mjs): New = Open, Investigating = In progress, Resolved = Fixed, False positive
// stays False positive (closed, but not counted as a fix), and an open alert under a suppression is Risk accepted.
export function detectionRisks(alerts) {
  const MAP = { New: 'Open', Investigating: 'In progress', Resolved: 'Fixed', 'False positive': 'False positive' };
  return (alerts || []).map(a => {
    let status = MAP[a.status] || 'Open';
    if (a.suppressed && OPEN.has(status)) status = 'Risk accepted';
    const closing = CLOSED.has(status) ? [...(a.history || [])].reverse().find(h => h.status === a.status) : null;
    return { id: `det|${a.id}`, area: 'Detections', severity: sevOf(a.severity), check: a.ruleId, title: a.rule || a.title || a.ruleId, object: a.entity?.name || '',
      status, owner: null, firstSeen: a.firstSeen || a.at, closedAt: closing ? closing.at : null, closedBy: closing ? closing.by : null, note: a.note || '', fix: '' };
  });
}

// ---- Daily state: certificate item lifecycle + one trend point per day ----
const countsBy = items => {
  const areas = Object.fromEntries(AREAS.map(a => [a, emptyCounts()]));
  for (const i of items.filter(isOpen)) areas[i.area][i.severity]++;
  return areas;
};
export const pointScore = areas => Object.values(areas).reduce((n, c) => n + SEV.reduce((m, s) => m + (c[s] || 0) * WEIGHT[s], 0), 0);
export const pointOpen = areas => Object.values(areas).reduce((n, c) => n + SEV.reduce((m, s) => m + (c[s] || 0), 0), 0);

// Pure. certRisks: what the inventory shows now. others: the AD CS and Detections items (for today's trend point).
// inventorySeen: false when the inventory is empty (nothing collected yet), so nothing is closed by mistake.
export function syncRisk(state, { certRisks = [], others = [], inventorySeen = true }, { now = new Date() } = {}) {
  const at = now.toISOString();
  const items = { ...(state?.items || {}) };
  const seen = new Set();
  for (const r of certRisks) {
    seen.add(r.id);
    const cur = items[r.id];
    if (!cur) items[r.id] = { ...r, status: 'Open', firstSeen: at, lastSeen: at, closedAt: null, closedBy: null, history: [{ at, status: 'Open', note: 'found in the inventory' }] };
    else if (cur.status === 'Fixed') items[r.id] = { ...cur, ...r, status: 'Open', lastSeen: at, closedAt: null, closedBy: null, history: [...cur.history, { at, status: 'Open', note: 'found again' }].slice(-20) };
    else items[r.id] = { ...cur, ...r, lastSeen: at };
  }
  if (inventorySeen) {
    for (const [id, it] of Object.entries(items)) {
      if (seen.has(id) || it.status === 'Fixed') continue;
      items[id] = { ...it, status: 'Fixed', closedAt: at, closedBy: 'verified: no longer in the inventory', history: [...it.history, { at, status: 'Fixed', note: 'no longer in the inventory' }].slice(-20) };
    }
  }
  // Closed certificate items are kept for two years: long enough for any audit period.
  for (const [id, it] of Object.entries(items)) if (it.status === 'Fixed' && Date.parse(it.closedAt) < now.getTime() - 730 * DAY) delete items[id];
  const areas = countsBy([...Object.values(items), ...others]);
  const point = { date: at.slice(0, 10), areas, open: pointOpen(areas), score: pointScore(areas) };
  const trend = [...(state?.trend || [])];
  if (trend.length && trend[trend.length - 1].date === point.date) trend[trend.length - 1] = point; else trend.push(point);
  return { items, trend: trend.slice(-730), startedAt: state?.startedAt || at };
}

// Days before the risk trend started still show AD CS: the findings tracker has kept its own daily point since its first audit.
export function mergeTrend(riskTrend = [], adcsTrend = []) {
  const byDate = new Map(riskTrend.map(p => [p.date, p]));
  for (const p of adcsTrend) {
    if (byDate.has(p.date)) continue;
    const areas = { 'AD CS': Object.fromEntries(SEV.map(s => [s, p[s] || 0])) };
    byDate.set(p.date, { date: p.date, areas, open: pointOpen(areas), score: pointScore(areas), adcsOnly: true });
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-730);
}

export function createRiskStore(dir, { now = () => new Date() } = {}) {
  const file = path.join(dir, 'risk-trend.json');
  let state = readJson(file) || { items: {}, trend: [] };
  let lastKey = null;
  return {
    file,
    sync(input) {
      const key = JSON.stringify([now().toISOString().slice(0, 13), input.certRisks.map(r => r.id + r.severity), input.others.map(i => i.id + i.status + i.severity), input.inventorySeen]);
      if (key === lastKey) return state;
      state = syncRisk(state, input, { now: now() });
      lastKey = key;
      try { writeJson(file, state); } catch (e) { console.error(`c360: risk trend not saved: ${e.message}`); }
      return state;
    },
    state: () => state
  };
}

// ---- What the Risk trend page shows ----
const weekStart = iso => { const d = new Date(`${iso.slice(0, 10)}T00:00:00Z`); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); return d.toISOString().slice(0, 10); };

export function riskView(state, { adcs = [], detections = [], adcsTrend = [], now = new Date() } = {}) {
  const t = now.getTime();
  const certs = Object.values(state?.items || {}).map(i => ({ ...i, owner: i.owner || null, note: '', fix: '' }));
  const items = [...adcs, ...certs, ...detections].map(i => {
    const fixBy = FIX_BY_DAYS[i.severity];
    const due = i.firstSeen ? new Date(Date.parse(i.firstSeen) + fixBy * DAY).toISOString() : null;
    const ageDays = i.firstSeen ? Math.max(0, Math.floor((t - Date.parse(i.firstSeen)) / DAY)) : null;
    const daysToClose = i.closedAt && i.firstSeen ? round1(Math.max(0, days(i.firstSeen, i.closedAt))) : null;
    const overdue = isOpen(i) && due !== null && Date.parse(due) < t;
    const onTime = i.status === 'Fixed' && daysToClose !== null ? daysToClose <= fixBy : null;
    return { ...i, fixBy, due, ageDays, daysToClose, overdue, onTime };
  }).sort((a, b) => Number(isOpen(b)) - Number(isOpen(a)) || Number(b.overdue) - Number(a.overdue) || SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || (b.ageDays ?? 0) - (a.ageDays ?? 0));
  const open = items.filter(isOpen);
  const since = d => t - d * DAY;
  const fixed = items.filter(i => i.status === 'Fixed' && i.closedAt);
  const fixed90 = fixed.filter(i => Date.parse(i.closedAt) >= since(90));
  const trend = mergeTrend(state?.trend || [], adcsTrend);
  const last = trend[trend.length - 1] || null;
  const first = [...trend].reverse().find(p => Date.parse(`${p.date}T00:00:00Z`) <= since(30)) || trend[0] || null;
  const ago30 = first && last && first.date !== last.date ? first : null;   // a comparison needs an earlier day
  const pct = (n, d) => (d ? Math.round((100 * n) / d) : null);
  const score = pointScore(countsBy(items));
  const bySeverity = SEV.map(s => {
    const mine = items.filter(i => i.severity === s), f90 = fixed90.filter(i => i.severity === s);
    return { severity: s, fixBy: FIX_BY_DAYS[s], open: mine.filter(isOpen).length, overdue: mine.filter(i => i.overdue).length, fixed90: f90.length,
      onTime90: pct(f90.filter(i => i.onTime).length, f90.length), medianDaysToFix: median(f90.map(i => i.daysToClose)), oldestOpenDays: Math.max(0, ...mine.filter(isOpen).map(i => i.ageDays ?? 0)) || (mine.some(isOpen) ? 0 : null) };
  });
  const byArea = AREAS.map(a => {
    const mine = items.filter(i => i.area === a), f90 = fixed90.filter(i => i.area === a);
    return { area: a, open: mine.filter(isOpen).length, critical: mine.filter(i => isOpen(i) && i.severity === 'critical').length, high: mine.filter(i => isOpen(i) && i.severity === 'high').length,
      overdue: mine.filter(i => i.overdue).length, accepted: mine.filter(i => i.status === 'Risk accepted').length,
      opened30: mine.filter(i => i.firstSeen && Date.parse(i.firstSeen) >= since(30)).length, fixed30: mine.filter(i => i.status === 'Fixed' && i.closedAt && Date.parse(i.closedAt) >= since(30)).length,
      medianDaysToFix: median(f90.map(i => i.daysToClose)), score: pointScore({ [a]: countsBy(mine)[a] }) };
  });
  const aging = AGE_BANDS.map(([label, lo, hi]) => ({ label, ...Object.fromEntries(SEV.map(s => [s, open.filter(i => i.severity === s && (i.ageDays ?? 0) >= lo && (i.ageDays ?? 0) <= hi).length])) }));
  // Opened and closed per week, last 12 weeks (Monday start): the burn-down.
  const weeks = [];
  for (let w = 11; w >= 0; w--) weeks.push(weekStart(new Date(t - w * 7 * DAY).toISOString()));
  const flow = weeks.map(week => ({ week, opened: items.filter(i => i.firstSeen && weekStart(i.firstSeen) === week).length, closed: items.filter(i => CLOSED.has(i.status) && i.closedAt && weekStart(i.closedAt) === week).length }));
  return {
    generatedAt: now.toISOString(), startedAt: state?.startedAt || null, fixByDays: FIX_BY_DAYS, weights: WEIGHT,
    summary: { open: open.length, ...Object.fromEntries(SEV.map(s => [s, open.filter(i => i.severity === s).length])), score, scoreThen: ago30 ? ago30.score : null, scoreThenDate: ago30 ? ago30.date : null,
      overdue: open.filter(i => i.overdue).length, accepted: items.filter(i => i.status === 'Risk accepted').length,
      opened30: items.filter(i => i.firstSeen && Date.parse(i.firstSeen) >= since(30)).length, fixed30: fixed.filter(i => Date.parse(i.closedAt) >= since(30)).length,
      onTime90: pct(fixed90.filter(i => i.onTime).length, fixed90.length), medianDaysToFix: median(fixed90.map(i => i.daysToClose)), days: trend.length, total: items.length, lastPoint: last ? last.date : null },
    bySeverity, byArea, aging, flow, trend, items
  };
}

// ---- Report and evidence pack ----
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmt = iso => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '');
const AREA_COLOR = { 'AD CS': '#7c3aed', 'Certificate posture': '#d9480f', 'Certificate expiry': '#b42318', Detections: '#1c6dd0' };

export function soc2RiskMapping(view) {
  const s = view.summary;
  return [
    { criterion: 'CC3.2', name: 'Identifies and assesses risk', evidence: 'One register of every risk c360 finds (AD CS, certificate posture, certificate expiry, detections), each with a severity and a weighted score.', result: `${s.open} open items, risk score ${s.score}`, file: 'register.csv' },
    { criterion: 'CC4.1', name: 'Ongoing evaluations', evidence: 'A point per day of open risk by area and severity, from the daily audit and the hourly collection.', result: `${s.days} day(s) of trend${s.scoreThen !== null ? `; score ${s.scoreThen} on ${s.scoreThenDate}, ${s.score} now` : ''}`, file: 'trend.csv' },
    { criterion: 'CC4.2', name: 'Evaluates and communicates deficiencies', evidence: `A fix-by target per severity (critical ${FIX_BY_DAYS.critical}, high ${FIX_BY_DAYS.high}, medium ${FIX_BY_DAYS.medium}, low ${FIX_BY_DAYS.low} days); every overdue item is listed with its owner.`, result: `${s.overdue} overdue; ${s.onTime90 === null ? 'no fixes in 90 days yet' : `${s.onTime90}% of fixes in 90 days on time`}`, file: 'register.csv' },
    { criterion: 'CC7.1', name: 'Detects configuration changes and vulnerabilities', evidence: 'Certificate posture (key size, signature, key protection, lifetime, sharing, shadow certificates) and AD CS hardening checked on every collection and audit.', result: `${view.byArea.filter(a => a.area !== 'Detections').reduce((n, a) => n + a.open, 0)} configuration items open`, file: 'register.csv' },
    { criterion: 'CC7.4', name: 'Responds to security incidents', evidence: 'Detections alerts carry triage status, a note and the time to close; false positives are closed with a reason, not counted as fixes.', result: `${view.byArea.find(a => a.area === 'Detections')?.open ?? 0} alerts open; median ${view.byArea.find(a => a.area === 'Detections')?.medianDaysToFix ?? 'n/a'} days to resolve`, file: 'register.csv' },
    { criterion: 'CC8.1', name: 'Manages changes', evidence: 'Closure is proof-based: certificate items close only when the inventory no longer shows them, AD CS items only when a newer audit no longer finds them.', result: `${s.fixed30} fixed in the last 30 days (verified)`, file: 'register.csv' }
  ];
}

export function riskTrendSvg(trend, { width = 720, height = 220 } = {}) {
  const pts = (trend || []).slice(-180);
  if (!pts.length) return '<p>No trend yet: one point is added each day.</p>';
  const pad = { l: 36, r: 12, t: 22, b: 28 };
  const max = Math.max(1, ...pts.map(p => p.open));
  const x = i => pad.l + (pts.length === 1 ? (width - pad.l - pad.r) / 2 : (i * (width - pad.l - pad.r)) / (pts.length - 1));
  const y = v => height - pad.b - (v * (height - pad.t - pad.b)) / max;
  const total = a => (a ? SEV.reduce((n, s) => n + (a[s] || 0), 0) : null);
  const line = (vals, color, extra = '') => { const p = vals.map((v, i) => (v === null ? null : `${x(i).toFixed(1)},${y(v).toFixed(1)}`)).filter(Boolean); return p.length ? `<polyline fill="none" stroke="${color}" stroke-width="2" ${extra} points="${p.join(' ')}"/>` : ''; };
  const lines = AREAS.map(a => line(pts.map(p => total(p.areas[a])), AREA_COLOR[a])).join('') + line(pts.map(p => p.open), '#555', 'stroke-dasharray="5 3" stroke-width="2.5"');
  const ticks = [0, Math.round(max / 2), max].map(v => `<text x="${pad.l - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11">${v}</text><line x1="${pad.l}" x2="${width - pad.r}" y1="${y(v)}" y2="${y(v)}" stroke="#ddd"/>`).join('');
  const labels = [0, pts.length - 1].filter((v, i, a) => a.indexOf(v) === i).map(i => `<text x="${x(i)}" y="${height - 8}" text-anchor="${i ? 'end' : 'start'}" font-size="11">${esc(pts[i].date)}</text>`).join('');
  const legend = [...AREAS.map(a => [a, AREA_COLOR[a]]), ['all open', '#555']].map(([k, c], i) => `<text x="${pad.l + i * 130}" y="12" font-size="11" fill="${c}">■ ${esc(k)}</text>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Open risk items per day by area">${ticks}${lines}${labels}${legend}</svg>`;
}

export function riskReportHtml(view, { files = [] } = {}) {
  const s = view.summary;
  const table = (head, rows) => `<table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') || `<tr><td colspan="${head.length}">None.</td></tr>`}</tbody></table>`;
  const overdue = view.items.filter(i => i.overdue);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Risk trend report ${esc(view.generatedAt.slice(0, 10))}</title>
<style>body{font:14px/1.45 system-ui,Arial,sans-serif;color:#1d2127;max-width:1100px;margin:24px auto;padding:0 16px}h1{font-size:24px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #ccd;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:8px 0;font-size:12.5px}th,td{border:1px solid #d5d8de;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f1f3f6}.k{display:inline-block;margin:0 18px 8px 0}.k b{display:block;font-size:22px}.muted{color:#5a6270}code{font-size:12px;word-break:break-all}@media print{h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>
<h1>Risk trend report</h1>
<p class="muted">Generated ${esc(fmt(view.generatedAt))} UTC by Certificates 360. Read-only: nothing on any CA, certificate, computer or cloud account was changed to produce it.${view.startedAt ? ` Risk trend kept since ${esc(fmt(view.startedAt))} UTC; earlier days show AD CS findings only.` : ''}</p>
<h2>Summary</h2>
<div><span class="k"><b>${s.open}</b>open items</span><span class="k"><b>${s.critical}</b>critical</span><span class="k"><b>${s.high}</b>high</span><span class="k"><b>${s.score}</b>risk score${s.scoreThen !== null ? ` (${esc(s.scoreThen)} on ${esc(s.scoreThenDate)})` : ''}</span><span class="k"><b>${s.overdue}</b>past fix-by date</span><span class="k"><b>${s.fixed30}</b>fixed in 30 days</span><span class="k"><b>${s.onTime90 ?? 'n/a'}${s.onTime90 === null ? '' : '%'}</b>fixed on time (90 days)</span><span class="k"><b>${s.medianDaysToFix ?? 'n/a'}</b>median days to fix</span></div>
<p>Risk score: each open item counts ${SEV.map(x => `${x} ${WEIGHT[x]}`).join(', ')}. Risk accepted and closed items do not count.</p>
<h2>SOC 2 Trust Services Criteria covered</h2>
${table(['Criterion', 'Name', 'What c360 shows', 'Result at report time', 'Evidence file'], soc2RiskMapping(view).map(m => [m.criterion, m.name, m.evidence, m.result, m.file]))}
<h2>Open risk over time</h2>
${riskTrendSvg(view.trend)}
<h2>By area</h2>
${table(['Area', 'Open', 'Critical', 'High', 'Past fix-by', 'Risk accepted', 'Opened in 30 days', 'Fixed in 30 days', 'Median days to fix (90 days)', 'Score'], view.byArea.map(a => [a.area, a.open, a.critical, a.high, a.overdue, a.accepted, a.opened30, a.fixed30, a.medianDaysToFix ?? '', a.score]))}
<h2>Time to closure against the fix-by targets</h2>
${table(['Severity', 'Fix by (days)', 'Open', 'Past fix-by', 'Oldest open (days)', 'Fixed in 90 days', 'On time', 'Median days to fix'], view.bySeverity.map(r => [r.severity, r.fixBy, r.open, r.overdue, r.oldestOpenDays ?? '', r.fixed90, r.onTime90 === null ? '' : `${r.onTime90}%`, r.medianDaysToFix ?? '']))}
<h2>Age of open items</h2>
${table(['Age', ...SEV], view.aging.map(b => [b.label, ...SEV.map(x => b[x])]))}
<h2>Opened and closed per week</h2>
${table(['Week of', 'Opened', 'Closed'], view.flow.map(w => [w.week, w.opened, w.closed]))}
<h2>Past the fix-by date</h2>
${table(['Severity', 'Area', 'Item', 'Object', 'Owner', 'Status', 'First seen', 'Due', 'Age (days)'], overdue.map(i => [i.severity, i.area, i.title, i.object, i.owner || '', i.status, fmt(i.firstSeen), fmt(i.due).slice(0, 10), i.ageDays]))}
<h2>Risk register</h2>
${table(['Severity', 'Area', 'Item', 'Object', 'Owner', 'Status', 'First seen', 'Closed', 'Days to close'], view.items.slice(0, 2000).map(i => [i.severity, i.area, i.title, i.object, i.owner || '', i.status + (i.note ? ` (${i.note})` : ''), fmt(i.firstSeen), i.closedAt ? `${fmt(i.closedAt)}${i.closedBy ? ` (${i.closedBy})` : ''}` : '', i.daysToClose ?? '']))}
<h2>Evidence</h2>
${files.length ? table(['File', 'SHA-256'], files.map(f => [f.name, f.sha256])) : '<p>Download the evidence pack (zip) for the hashed CSV and JSON files behind this report.</p>'}
</body></html>`;
}

export function riskEvidenceFiles(view) {
  const evidence = { title: 'Certificates 360 risk trend evidence', exportedAt: view.generatedAt, method: 'Read-only: built from c360\'s own inventory, AD CS findings tracker and Detections triage state. Nothing was changed.',
    fixByDays: FIX_BY_DAYS, weights: WEIGHT, summary: view.summary, byArea: view.byArea, bySeverity: view.bySeverity, aging: view.aging, flow: view.flow, soc2: soc2RiskMapping(view), trend: view.trend, items: view.items };
  const files = [
    { name: 'evidence.json', body: JSON.stringify(evidence, null, 1) },
    { name: 'register.csv', body: toCsv([['id', 'area', 'severity', 'check', 'title', 'object', 'owner', 'status', 'note', 'first_seen', 'closed_at', 'closed_by', 'days_to_close', 'fix_by_days', 'due', 'overdue', 'fixed_on_time'],
      ...view.items.map(i => [i.id, i.area, i.severity, i.check, i.title, i.object, i.owner, i.status, i.note, i.firstSeen, i.closedAt, i.closedBy, i.daysToClose, i.fixBy, i.due, i.overdue ? 'yes' : 'no', i.onTime === null ? '' : i.onTime ? 'yes' : 'no'])]) },
    { name: 'trend.csv', body: toCsv([['date', 'open', 'score', 'adcs_only', ...AREAS.flatMap(a => SEV.map(s => `${a.toLowerCase().replace(/[^a-z]+/g, '_')}_${s}`))],
      ...view.trend.map(p => [p.date, p.open, p.score, p.adcsOnly ? 'yes' : 'no', ...AREAS.flatMap(a => SEV.map(s => (p.areas[a] ? p.areas[a][s] || 0 : '')))])]) }
  ].map(f => ({ ...f, sha256: sha256(f.body) }));
  const report = riskReportHtml(view, { files: files.map(({ name, sha256: h }) => ({ name, sha256: h })) });
  files.unshift({ name: 'report.html', body: report, sha256: sha256(report) });
  const sums = files.map(f => `${f.sha256}  ${f.name}`).join('\n') + '\n';
  files.push({ name: 'SHA256SUMS.txt', body: sums, sha256: sha256(sums) });
  return files;
}
