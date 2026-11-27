// AD CS findings tracker and SOC 2 audit report (item 3). Every finding from the AD CS pages (hardening paths, failed
// relay controls, issued certificate review, CA health) becomes a tracked item with an owner, the exact fix, a status
// and dates. Closing is proof-based: an item becomes Fixed only when a newer audit of its forest no longer finds it,
// and that audit's time is the closed date. People set owner, status (Open, In progress, Risk accepted) and a note.
// State lives in data/tests/adcs-tracker.json; a daily point per day feeds the trend chart.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import path from 'node:path';

export const STATUSES = ['Open', 'In progress', 'Risk accepted', 'Fixed'];
export const SET_BY_PERSON = ['Open', 'In progress', 'Risk accepted'];
const SEV = ['critical', 'high', 'medium', 'low'];
const isOpen = s => s === 'Open' || s === 'In progress';

// Every finding on the AD CS pages, in one shape.
export function trackerCandidates(audit) {
  if (!audit) return [];
  const out = [];
  const push = (f, source) => out.push({ id: f.id, source, forest: f.forest || audit.forest?.name || null, severity: SEV.includes(f.severity) ? f.severity : 'low',
    check: f.esc || f.check || source, title: f.title, object: f.displayName || f.object || f.ca || '', detail: f.detail || '', fix: f.fix || '', reference: f.reference || null });
  for (const f of audit.findings || []) push(f, 'hardening');
  for (const c of (audit.controls || []).filter(x => x.status === 'fail' || x.status === 'warn')) {
    push({ id: `control|${c.id}`, forest: c.forest, severity: c.status === 'fail' ? 'high' : 'medium', esc: c.control, title: `${c.title} (${c.ca})`, object: c.ca, detail: c.detail, fix: c.fix, reference: c.reference }, 'control');
  }
  for (const f of audit.review?.findings || audit.issued?.findings || []) push(f, 'issued');
  for (const c of (audit.health?.checks || []).filter(x => x.status === 'fail' || x.status === 'warn')) push({ ...c, esc: `Health: ${c.check}`, object: c.ca }, 'health');
  return out;
}

const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
function writeJson(file, value) { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(`${file}.tmp`, JSON.stringify(value)); renameSync(`${file}.tmp`, file); }
function err(message, status = 400) { const e = new Error(message); e.status = status; return e; }

// Pure: applies one audit to the tracker state. owners: forest -> default owner (from the AD CS target).
export function syncTracker(state, audit, { now = new Date(), owners = {} } = {}) {
  const items = { ...(state?.items || {}) };
  const trend = [...(state?.trend || [])];
  const forestAt = new Map((audit?.forests || [{ name: audit?.forest?.name, collectedAt: audit?.summary?.collectedAt }]).filter(f => f.name).map(f => [f.name, f.collectedAt]));
  const seen = new Set();
  for (const c of trackerCandidates(audit)) {
    seen.add(c.id);
    const at = forestAt.get(c.forest) || now.toISOString();
    const cur = items[c.id];
    if (!cur) {
      items[c.id] = { ...c, owner: owners[c.forest] || 'PKI team', status: 'Open', note: '', firstSeen: at, lastSeen: at, closedAt: null, closedBy: null,
        history: [{ at: now.toISOString(), by: 'audit', status: 'Open', note: 'found by the audit' }] };
    } else {
      const reopened = cur.status === 'Fixed';
      items[c.id] = { ...cur, ...c, lastSeen: at, status: reopened ? 'Open' : cur.status, closedAt: reopened ? null : cur.closedAt, closedBy: reopened ? null : cur.closedBy,
        history: reopened ? [...cur.history, { at: now.toISOString(), by: 'audit', status: 'Open', note: 'found again by a later audit' }] : cur.history };
    }
  }
  // Gone from a newer audit of the same forest = fixed, verified; the audit time is the closed date.
  for (const [id, it] of Object.entries(items)) {
    if (seen.has(id) || it.status === 'Fixed') continue;
    const at = forestAt.get(it.forest);
    if (!at || Date.parse(at) <= Date.parse(it.lastSeen)) continue;
    items[id] = { ...it, status: 'Fixed', closedAt: at, closedBy: 'verified by audit', history: [...it.history, { at: now.toISOString(), by: 'audit', status: 'Fixed', note: `not found by the audit of ${String(at).slice(0, 16).replace('T', ' ')} UTC` }] };
  }
  const all = Object.values(items);
  const open = all.filter(i => isOpen(i.status));
  const today = now.toISOString().slice(0, 10);
  const point = { date: today, open: open.length, ...Object.fromEntries(SEV.map(s => [s, open.filter(i => i.severity === s).length])),
    accepted: all.filter(i => i.status === 'Risk accepted').length, fixed: all.filter(i => i.status === 'Fixed').length };
  const last = trend[trend.length - 1];
  if (last && last.date === today) trend[trend.length - 1] = point; else trend.push(point);
  return { items, trend: trend.slice(-730) };
}

export function createAdcsTracker(dir, { now = () => new Date() } = {}) {
  const file = path.join(dir, 'adcs-tracker.json');
  let state = readJson(file) || { items: {}, trend: [] };
  let lastKey = null;
  return {
    file,
    // Called whenever the inventory is rebuilt (a new audit landed). Cheap no-op when nothing changed.
    sync(audit, owners = {}) {
      if (!audit) return state;
      const key = JSON.stringify([(audit.forests || []).map(f => f.collectedAt), now().toISOString().slice(0, 10), trackerCandidates(audit).length]);
      if (key === lastKey) return state;
      state = syncTracker(state, audit, { now: now(), owners });
      lastKey = key;
      try { writeJson(file, state); } catch (e) { console.error(`c360: findings tracker not saved: ${e.message}`); }
      return state;
    },
    update(id, patch, by) {
      const it = state.items[id];
      if (!it) throw err('no such finding', 404);
      const next = { ...it };
      const changes = [];
      if (patch.owner !== undefined) {
        const o = String(patch.owner).trim();
        if (!/^[^\u0000-\u001f\u007f<>]{1,100}$/.test(o)) throw err('owner: 1 to 100 characters, no < >');
        if (o !== it.owner) { next.owner = o; changes.push(`owner ${o}`); }
      }
      if (patch.status !== undefined) {
        if (!SET_BY_PERSON.includes(patch.status)) throw err(`status must be one of ${SET_BY_PERSON.join(', ')}; Fixed is set only by an audit that no longer finds it`);
        if (it.status === 'Fixed') throw err('this finding is fixed (verified by the audit); it reopens by itself if a later audit finds it again', 409);
        if (patch.status !== it.status) { next.status = patch.status; changes.push(`status ${patch.status}`); }
      }
      if (patch.note !== undefined) {
        const n = String(patch.note).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, 1000);
        if (next.status === 'Risk accepted' && !n && !it.note) throw err('Risk accepted needs a note: who accepted it, why, and until when');
        if (n !== it.note) { next.note = n; changes.push('note'); }
      } else if (patch.status === 'Risk accepted' && !it.note) throw err('Risk accepted needs a note: who accepted it, why, and until when');
      if (!changes.length) return it;
      next.history = [...it.history, { at: now().toISOString(), by: String(by || 'someone').slice(0, 120), status: next.status, note: changes.join(', ') + (patch.note ? `: ${next.note}` : '') }];
      state = { ...state, items: { ...state.items, [id]: next } };
      writeJson(file, state);
      return next;
    },
    view() {
      const items = Object.values(state.items).sort((a, b) => Number(isOpen(b.status)) - Number(isOpen(a.status)) || SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || String(a.forest).localeCompare(String(b.forest)) || a.title.localeCompare(b.title));
      return { items, trend: state.trend, summary: trackerSummary(items, now()) };
    }
  };
}

export function trackerSummary(items, now = new Date()) {
  const open = items.filter(i => isOpen(i.status));
  const ago = d => now.getTime() - d * 86400000;
  const fixed = items.filter(i => i.status === 'Fixed');
  const ttf = fixed.filter(i => i.closedAt && i.firstSeen).map(i => (Date.parse(i.closedAt) - Date.parse(i.firstSeen)) / 86400000);
  return { open: open.length, ...Object.fromEntries(SEV.map(s => [s, open.filter(i => i.severity === s).length])), inProgress: items.filter(i => i.status === 'In progress').length,
    accepted: items.filter(i => i.status === 'Risk accepted').length, fixed: fixed.length,
    fixed30: fixed.filter(i => Date.parse(i.closedAt) >= ago(30)).length, fixed90: fixed.filter(i => Date.parse(i.closedAt) >= ago(90)).length,
    medianDaysToFix: ttf.length ? Math.round(ttf.sort((a, b) => a - b)[Math.floor(ttf.length / 2)] * 10) / 10 : null, total: items.length };
}

// ---- Report and evidence pack ----
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const csvCell = v => { const s = v === null || v === undefined ? '' : Array.isArray(v) ? v.join('; ') : String(v); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${s.replace(/^([=+\-@])/, "'$1").replace(/"/g, '""')}"` : s; };
export const toCsv = rows => rows.map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
const sha256 = s => createHash('sha256').update(s).digest('hex');

// Which SOC 2 Trust Services Criteria each part of the audit is evidence for.
export function soc2Mapping(audit, tracker) {
  const items = tracker?.items || [];
  const open = src => items.filter(i => isOpen(i.status) && src.includes(i.source)).length;
  const s = audit?.summary || {};
  return [
    { criterion: 'CC6.1', name: 'Logical access security', evidence: 'Certificate template enrollment and edit rights checked against ESC1-ESC16; CA private key storage.', result: `${s.critical ?? 0} critical, ${s.high ?? 0} high hardening findings; ${open(['hardening'])} hardening items open`, file: 'findings.csv' },
    { criterion: 'CC6.3', name: 'Role-based access and least privilege', evidence: 'Who holds Manage CA, Issue and Manage Certificates and Auditor on each CA; role separation; non-admin CA managers (ESC7).', result: `${(audit?.health?.checks || []).filter(c => c.check === 'role-separation' && c.status !== 'pass').length} CA(s) without role separation`, file: 'health.csv' },
    { criterion: 'CC6.6', name: 'Protection against threats from outside the boundary', evidence: 'KB5005413 NTLM relay mitigations on enrollment endpoints and CA RPC (ESC8, ESC11).', result: `${s.controlsPass ?? 0} of ${s.controls ?? 0} relay and CA controls passing`, file: 'controls.csv' },
    { criterion: 'CC7.1', name: 'Detection of configuration changes and vulnerabilities', evidence: 'Automated read-only audit of every AD CS target, daily, with dated, hashed results; CA health (certificate and CRL expiry, CDP/AIA reachability, audit settings).', result: `${(audit?.forests || []).length} forest(s); health ${s.health?.fail ?? 0} failing, ${s.health?.warn ?? 0} warnings`, file: 'health.csv' },
    { criterion: 'CC7.2', name: 'Monitoring for anomalies', evidence: 'Every certificate the CAs issued in the review window checked for risky templates, names that are not the requester, SAN attributes, on-behalf requests and privileged accounts.', result: `${s.review?.certificates ?? 0} certificates reviewed, ${s.review?.flagged ?? 0} flagged`, file: 'issued.csv' },
    { criterion: 'CC7.4', name: 'Incident response', evidence: 'Each flagged certificate carries the response: confirm with the requester, revoke with approval, check logons with the certificate.', result: `${items.filter(i => i.source === 'issued' && isOpen(i.status)).length} issued-certificate items open`, file: 'findings.csv' },
    { criterion: 'CC8.1', name: 'Change management', evidence: 'Findings tracker: owner, exact fix, status and dates; closure only when a later audit no longer finds it (closed date = that audit).', result: `${items.filter(i => i.status === 'Fixed').length} fixed (verified), ${items.filter(i => isOpen(i.status)).length} open, ${items.filter(i => i.status === 'Risk accepted').length} risk accepted`, file: 'findings.csv' }
  ];
}

export function trendSvg(trend, { width = 720, height = 220 } = {}) {
  const pts = (trend || []).slice(-90);
  if (!pts.length) return '<p>No trend yet: one point is added each day the audit runs.</p>';
  const pad = { l: 36, r: 12, t: 12, b: 28 };
  const max = Math.max(1, ...pts.map(p => p.open));
  const x = i => pad.l + (pts.length === 1 ? (width - pad.l - pad.r) / 2 : (i * (width - pad.l - pad.r)) / (pts.length - 1));
  const y = v => height - pad.b - (v * (height - pad.t - pad.b)) / max;
  const series = [['critical', '#b42318'], ['high', '#d9480f'], ['medium', '#b08800'], ['low', '#1c6dd0']];
  const lines = series.map(([k, c]) => `<polyline fill="none" stroke="${c}" stroke-width="2" points="${pts.map((p, i) => `${x(i).toFixed(1)},${y(p[k] || 0).toFixed(1)}`).join(' ')}"/>`).join('');
  const total = `<polyline fill="none" stroke="#555" stroke-width="2.5" stroke-dasharray="5 3" points="${pts.map((p, i) => `${x(i).toFixed(1)},${y(p.open).toFixed(1)}`).join(' ')}"/>`;
  const ticks = [0, Math.round(max / 2), max].map(v => `<text x="${pad.l - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11">${v}</text><line x1="${pad.l}" x2="${width - pad.r}" y1="${y(v)}" y2="${y(v)}" stroke="#ddd"/>`).join('');
  const labels = [0, pts.length - 1].filter((v, i, a) => a.indexOf(v) === i).map(i => `<text x="${x(i)}" y="${height - 8}" text-anchor="${i ? 'end' : 'start'}" font-size="11">${esc(pts[i].date)}</text>`).join('');
  const legend = [...series, ['open (all)', '#555']].map(([k, c], i) => `<text x="${pad.l + 120 + i * 95}" y="${pad.t + 2}" font-size="11" fill="${c}">■ ${esc(k)}</text>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Open AD CS findings per day by severity">${ticks}${lines}${total}${labels}${legend}</svg>`;
}

const fmt = iso => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '');
// The audit report: one self-contained HTML page (no scripts), printable to PDF.
export function auditReportHtml(audit, tracker, { now = new Date(), evidenceSha256 = null, files = [] } = {}) {
  const s = audit?.summary || {}, t = tracker?.summary || trackerSummary(tracker?.items || [], now);
  const table = (head, rows) => `<table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') || `<tr><td colspan="${head.length}">None.</td></tr>`}</tbody></table>`;
  const forests = audit?.forests || [];
  const items = tracker?.items || [];
  const health = audit?.health || { checks: [], forests: [] };
  const review = audit?.review || { rows: [], findings: [], perCa: [] };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>AD CS audit report ${esc(now.toISOString().slice(0, 10))}</title>
<style>body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#1d2127;max-width:1100px;margin:24px auto;padding:0 16px}h1{font-size:24px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #ccd;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:8px 0;font-size:12.5px}th,td{border:1px solid #d5d8de;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f1f3f6}.k{display:inline-block;margin:0 18px 8px 0}.k b{display:block;font-size:22px}.muted{color:#5a6270}code{font-size:12px;word-break:break-all}@media print{h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>
<h1>AD CS audit report</h1>
<p class="muted">Generated ${esc(fmt(now.toISOString()))} UTC by Certificates 360. Read-only audit: nothing on any CA or in Active Directory was changed to produce it.</p>
<h2>Scope</h2>
${table(['Forest', 'CA(s)', 'Audited (UTC)', 'Read on', 'Target', 'Owner'], forests.map(f => [f.name, (f.cas || []).join(', '), fmt(f.collectedAt), f.collectedFrom || f.host || '', f.target?.name || '', f.target?.owner || '']))}
<p>Method: the c360 AD CS audit runs inside each CA (PowerShell Direct from the Hyper-V host, or locally) with a stored, least-exposure login; it reads certificate templates and PKI objects over LDAP, the CA registry and database (read-only view), the CA's CRLs, and fetches every CDP, AIA and OCSP address. Results are kept as dated envelopes; this report and its evidence files are hashed with SHA-256.</p>
<h2>Summary</h2>
<div><span class="k"><b>${t.open}</b>open findings</span><span class="k"><b>${t.critical}</b>critical</span><span class="k"><b>${t.high}</b>high</span><span class="k"><b>${t.fixed30}</b>fixed in 30 days (verified)</span><span class="k"><b>${t.accepted}</b>risk accepted</span><span class="k"><b>${t.medianDaysToFix ?? 'n/a'}</b>median days to fix</span></div>
<p>Hardening: ${s.critical ?? 0} critical, ${s.high ?? 0} high, ${s.medium ?? 0} medium, ${s.low ?? 0} low; ${s.controlsPass ?? 0} of ${s.controls ?? 0} relay and CA controls passing. Issued certificates: ${s.review?.certificates ?? 0} reviewed, ${s.review?.flagged ?? 0} flagged. CA health: ${s.health?.fail ?? 0} failing, ${s.health?.warn ?? 0} warnings, ${s.health?.pass ?? 0} passing.</p>
<h2>SOC 2 Trust Services Criteria covered</h2>
${table(['Criterion', 'Name', 'What c360 checks', 'Result at report time', 'Evidence file'], soc2Mapping(audit, tracker).map(m => [m.criterion, m.name, m.evidence, m.result, m.file]))}
<h2>Open findings over time</h2>
${trendSvg(tracker?.trend)}
<h2>Findings tracker</h2>
${table(['Severity', 'Forest', 'Finding', 'Object', 'Owner', 'Status', 'First seen', 'Closed', 'Exact fix'], items.map(i => [i.severity, i.forest, i.title, i.object, i.owner, i.status + (i.note ? ` (${i.note})` : ''), fmt(i.firstSeen), i.closedAt ? `${fmt(i.closedAt)} (${i.closedBy})` : '', i.fix]))}
<h2>CA hierarchy</h2>
${health.forests.map(f => `<p><b>${esc(f.forest)}</b>${f.ca ? ` (audited CA: ${esc(f.ca)}, ${esc(f.type || '')}; key storage ${esc(f.keyProvider || 'unknown')}; CRL ${esc(f.crlSchedule || 'unknown')})` : ''}</p>${table(['Role', 'CA', 'Issued by', 'Valid to', 'Days left', 'Key', 'Where seen'], f.hierarchy.map(n => [n.role + (n.offline ? ' (offline)' : ''), n.name, n.parentName || 'self-signed', fmt(n.notAfter).slice(0, 10), n.daysLeft, `${n.keyAlgorithm || ''} ${n.keySize || ''}`, n.where.join(', ')]))}${table(['CA role', 'Held by'], (f.roles || []).filter(r => r.holders.length).map(r => [r.label, r.holders.join(', ')]))}`).join('')}
<h2>CA health checks</h2>
${table(['Status', 'Severity', 'Forest', 'Check', 'Found'], health.checks.map(c => [c.status, c.severity || '', c.forest, c.title, c.detail]))}
<h2>Issued certificates review</h2>
${table(['Forest', 'CA', 'Window (days)', 'Reviewed', 'Valid', 'Can log on', 'Flagged'], review.perCa.map(p => [p.forest, p.ca, p.days, p.certificates, p.valid, p.logon, p.flagged]))}
${table(['Severity', 'Forest', 'CA', 'Request', 'Requester', 'Template', 'Subject / SAN', 'Why flagged'], review.rows.filter(r => r.flags.length).slice(0, 500).map(r => [r.severity, r.forest, r.ca, r.id, r.requester, r.template, [r.subjectCn, ...r.sans].filter(Boolean).join('; '), r.flags.map(f => f.label).join('; ')]))}
<h2>NTLM relay mitigations (KB5005413) and CA settings</h2>
${table(['Status', 'Forest', 'CA', 'Check', 'Found'], (audit?.controls || []).map(c => [c.status, c.forest || '', c.ca, c.title, c.detail]))}
<h2>Evidence</h2>
${evidenceSha256 ? `<p>SHA-256 of evidence.json: <code>${esc(evidenceSha256)}</code></p>` : ''}
${files.length ? table(['File', 'SHA-256'], files.map(f => [f.name, f.sha256])) : '<p>Download the evidence pack (zip) for the hashed CSV and JSON files behind this report.</p>'}
</body></html>`;
}

export function evidenceFiles(audit, tracker, { now = new Date() } = {}) {
  const items = tracker?.items || [];
  const evidence = { title: 'AD CS audit evidence', exportedAt: now.toISOString(), method: 'Read-only: LDAP, CA registry, CA database view, CRL and CDP/AIA fetches. Nothing was changed.',
    scope: (audit?.forests || []).map(f => ({ forest: f.name, cas: f.cas, collectedAt: f.collectedAt, target: f.target || null })),
    summary: audit?.summary || null, tracker: { summary: tracker?.summary || trackerSummary(items, now), items, trend: tracker?.trend || [] },
    hardening: { findings: audit?.findings || [], controls: audit?.controls || [] },
    health: audit?.health || null, issuedReview: { perCa: audit?.review?.perCa || [], findings: audit?.review?.findings || [], rows: audit?.review?.rows || [] },
    soc2: soc2Mapping(audit, tracker) };
  const json = JSON.stringify(evidence, null, 1);
  const files = [
    { name: 'evidence.json', body: json },
    { name: 'findings.csv', body: toCsv([['id', 'source', 'severity', 'forest', 'check', 'title', 'object', 'owner', 'status', 'note', 'first_seen', 'last_seen', 'closed_at', 'closed_by', 'fix', 'reference'],
      ...items.map(i => [i.id, i.source, i.severity, i.forest, i.check, i.title, i.object, i.owner, i.status, i.note, i.firstSeen, i.lastSeen, i.closedAt, i.closedBy, i.fix, i.reference])]) },
    { name: 'controls.csv', body: toCsv([['forest', 'ca', 'control', 'title', 'status', 'detail', 'fix'], ...(audit?.controls || []).map(c => [c.forest, c.ca, c.control, c.title, c.status, c.detail, c.fix])]) },
    { name: 'health.csv', body: toCsv([['forest', 'ca_or_object', 'check', 'title', 'status', 'severity', 'detail', 'fix'], ...(audit?.health?.checks || []).map(c => [c.forest, c.ca, c.check, c.title, c.status, c.severity, c.detail, c.fix]),
      ...(audit?.health?.forests || []).flatMap(f => f.hierarchy.map(n => [f.forest, n.name, 'hierarchy', `${n.role}${n.offline ? ' (offline)' : ''} issued by ${n.parentName || 'itself'}`, 'info', '', `valid to ${n.notAfter}; ${n.keyAlgorithm || ''} ${n.keySize || ''}; seen in ${n.where.join(', ')}`, ''])),
      ...(audit?.health?.forests || []).flatMap(f => (f.roles || []).map(r => [f.forest, f.ca, 'ca-role', r.label, 'info', '', r.holders.join('; '), '']))]) },
    { name: 'issued.csv', body: toCsv([['forest', 'ca', 'request_id', 'requester', 'caller', 'template', 'subject', 'san', 'can_log_on', 'sid_extension', 'not_before', 'not_after', 'serial', 'flags', 'severity'],
      ...(audit?.review?.rows || []).map(r => [r.forest, r.ca, r.id, r.requester, r.caller, r.template, r.subject, r.sans, r.auth ? 'yes' : 'no', r.sidExtension ? 'yes' : 'no', r.notBefore, r.notAfter, r.serial, r.flags.map(f => f.label), r.severity])]) }
  ].map(f => ({ ...f, sha256: sha256(f.body) }));
  const evidenceSha256 = files[0].sha256;
  const report = auditReportHtml(audit, tracker, { now, evidenceSha256, files: files.map(({ name, sha256: h }) => ({ name, sha256: h })) });
  files.unshift({ name: 'report.html', body: report, sha256: sha256(report) });
  const sums = files.map(f => `${f.sha256}  ${f.name}`).join('\n') + '\n';
  files.push({ name: 'SHA256SUMS.txt', body: sums, sha256: sha256(sums) });
  return { files, evidenceSha256 };
}

// ---- A small zip writer (deflate, no dependencies) ----
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
export const crc32 = buf => { let c = 0xffffffff; for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
export function zip(files, date = new Date()) {
  const dosTime = ((date.getUTCHours() << 11) | (date.getUTCMinutes() << 5) | (date.getUTCSeconds() >> 1)) & 0xffff;
  const dosDate = (((date.getUTCFullYear() - 1980) << 9) | ((date.getUTCMonth() + 1) << 5) | date.getUTCDate()) & 0xffff;
  const locals = [], centrals = [];
  let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8'), data = Buffer.isBuffer(f.body) ? f.body : Buffer.from(f.body, 'utf8');
    const packed = deflateRawSync(data), crc = crc32(data);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0); head.writeUInt16LE(20, 4); head.writeUInt16LE(0x0800, 6); head.writeUInt16LE(8, 8); head.writeUInt16LE(dosTime, 10); head.writeUInt16LE(dosDate, 12);
    head.writeUInt32LE(crc, 14); head.writeUInt32LE(packed.length, 18); head.writeUInt32LE(data.length, 22); head.writeUInt16LE(name.length, 26); head.writeUInt16LE(0, 28);
    locals.push(head, name, packed);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6); cen.writeUInt16LE(0x0800, 8); cen.writeUInt16LE(8, 10); cen.writeUInt16LE(dosTime, 12); cen.writeUInt16LE(dosDate, 14);
    cen.writeUInt32LE(crc, 16); cen.writeUInt32LE(packed.length, 20); cen.writeUInt32LE(data.length, 24); cen.writeUInt16LE(name.length, 28); cen.writeUInt32LE(offset, 42);
    centrals.push(cen, name);
    offset += head.length + name.length + packed.length;
  }
  const cdir = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cdir.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdir, end]);
}
