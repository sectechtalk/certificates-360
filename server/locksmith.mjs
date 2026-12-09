// Locksmith cross-check: a second opinion on the AD CS attack paths c360 finds.
// Locksmith (github.com/jakehildreth/Locksmith, free, MIT) runs inside the CA right after the c360
// audit, in Mode 2 only (find and list; it never fixes anything). tools/Invoke-C360AdcsAudit.ps1 adds its CSV rows to
// the adcsaudit run as adcs.locksmith = { ran, reason, version, commit, computer, issues[] { forest, technique, name,
// issue, risk } }. This module cleans that block and lines Locksmith's rows up against c360's own findings:
//   agree           both tools report this attack path on this object
//   locksmith-only  Locksmith reports it, c360 does not (look at it: c360 may miss it, or Locksmith may be stricter)
//   c360-only       c360 reports it, Locksmith does not (for an attack path Locksmith checks)
//   not-compared    an attack path only one of the tools checks (Locksmith auditing checks, c360 "Key export")

const str = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);

// Attack paths Locksmith checks (Technique column). ESC15 is written 'ESC15/EKUwu'; 'DETECT' is its auditing check.
export const LOCKSMITH_PATHS = ['ESC1', 'ESC2', 'ESC3', 'ESC4', 'ESC5', 'ESC6', 'ESC7', 'ESC8', 'ESC9', 'ESC11', 'ESC13', 'ESC15', 'ESC16', 'ESC17'];
export const LOCKSMITH_REF = 'https://github.com/jakehildreth/Locksmith';

export function lsTechnique(t) {
  const s = String(t || '').toUpperCase().trim();
  if (s === 'DETECT') return 'Auditing';
  const m = s.match(/^ESC\d+/);
  if (m) return m[0];
  if (s === 'EKUWU') return 'ESC15';
  return s || 'Other';
}

export function cleanLocksmith(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const issues = (Array.isArray(raw.issues) ? raw.issues : raw.issues ? [raw.issues] : []).slice(0, 500)
    .filter(i => i && typeof i === 'object')
    .map(i => ({ forest: str(i.forest, 255), technique: str(i.technique, 40), name: str(i.name, 255), issue: str(i.issue, 2000), risk: str(i.risk, 40) }))
    .filter(i => i.technique || i.name);
  return { ran: raw.ran === true, reason: str(raw.reason, 500), version: str(raw.version, 40), commit: str(raw.commit, 40), computer: str(raw.computer, 100), issues };
}

const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
// One Locksmith row matches a c360 finding when the attack path is the same and the object names agree. Locksmith names
// a template by its display name or cn, a CA by its CA name, a container by its name; c360 keeps object (cn or CA name)
// and displayName, and ESC8 objects read "<CA> <path>".
function sameObject(row, f) {
  const n = norm(row.name);
  if (!n) return false;
  return [f.object, f.displayName, ...(f.cas || [])].map(norm).filter(Boolean).some(o => o === n || (n.length > 3 && o.includes(n)) || (o.length > 3 && n.includes(o)));
}

// lsm: cleanLocksmith output. findings: c360 findings of the same run (auditAdcs). Returns null when no block came in.
export function locksmithCrossCheck(lsm, findings) {
  if (!lsm) return null;
  const base = { ran: lsm.ran, reason: lsm.reason, version: lsm.version, commit: lsm.commit, computer: lsm.computer, reference: LOCKSMITH_REF };
  if (!lsm.ran) return { ...base, rows: [], summary: { agree: 0, locksmithOnly: 0, c360Only: 0, notCompared: 0, locksmithIssues: 0 } };
  const used = new Set();
  const rows = lsm.issues.map(i => {
    const esc = lsTechnique(i.technique);
    if (!LOCKSMITH_PATHS.includes(esc)) return { status: 'not-compared', esc, object: i.name, locksmith: i.issue, risk: i.risk, c360: null };
    const hit = findings.find(f => f.esc === esc && sameObject(i, f));
    if (hit) used.add(hit.id);
    return { status: hit ? 'agree' : 'locksmith-only', esc, object: i.name, locksmith: i.issue, risk: i.risk, c360: hit ? hit.title : null, findingId: hit ? hit.id : null };
  });
  for (const f of findings) {
    if (used.has(f.id)) continue;
    rows.push({ status: LOCKSMITH_PATHS.includes(f.esc) ? 'c360-only' : 'not-compared', esc: f.esc, object: f.displayName || f.object, locksmith: null, risk: null, c360: f.title, findingId: f.id });
  }
  const ORDER = { 'locksmith-only': 0, 'c360-only': 1, agree: 2, 'not-compared': 3 };
  rows.sort((a, b) => ORDER[a.status] - ORDER[b.status] || a.esc.localeCompare(b.esc, 'en', { numeric: true }) || String(a.object).localeCompare(String(b.object)));
  const n = s => rows.filter(r => r.status === s).length;
  return { ...base, rows, summary: { agree: n('agree'), locksmithOnly: n('locksmith-only'), c360Only: n('c360-only'), notCompared: n('not-compared'), locksmithIssues: lsm.issues.length } };
}
