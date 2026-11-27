// Detections: hunting rules for certificate, private key and app credential abuse, each mapped to MITRE ATT&CK.
// Three sources, all read-only:
//   defender   Microsoft Defender XDR advanced hunting (KQL) through Microsoft Graph POST /security/runHuntingQuery.
//              Included with Defender for Endpoint P2 / Microsoft 365 Defender: 30 days of data, no SIEM, no cost.
//              Needs the Graph application permission ThreatHunting.Read.All on the collector app.
//   entra      the Entra audit log (Graph GET /auditLogs/directoryAudits). Needs AuditLog.Read.All.
//   inventory  c360's own inventory: no extra permission, works as soon as the collectors run.
// The detections collector runs in the container's schedule (like entra and keyvault) and writes one envelope
// (detections-<host>.json) with each rule's run result and its hits. People triage the hits on the Detections page:
// status, note, and "suppress similar" with a written reason (tuning). That state lives in data/tests/detections.json.
// Nothing here changes anything in Defender, Entra or on a computer. The "query" is a fixed list in this file; the
// page never sends KQL of its own.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { entraSettings } from './entra.mjs';

const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const DETECTIONS_COLLECTOR = 'detections';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const ALERT_STATUSES = ['New', 'Investigating', 'False positive', 'Resolved'];
const GRAPH = 'https://graph.microsoft.com/v1.0';
export const PERMISSION = { defender: 'ThreatHunting.Read.All', entra: 'AuditLog.Read.All' };
const GRANT_SCRIPT = 'tools/Grant-C360DetectionsAccess.ps1';
const DAY = 86400000;

// MITRE ATT&CK techniques the rules use: id -> name and tactic (Enterprise matrix).
export const TECHNIQUES = {
  'T1552.004': { name: 'Unsecured Credentials: Private Keys', tactic: 'Credential Access' },
  'T1649': { name: 'Steal or Forge Authentication Certificates', tactic: 'Credential Access' },
  'T1553.004': { name: 'Subvert Trust Controls: Install Root Certificate', tactic: 'Defense Evasion' },
  'T1105': { name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  'T1140': { name: 'Deobfuscate/Decode Files or Information', tactic: 'Defense Evasion' },
  'T1098.001': { name: 'Account Manipulation: Additional Cloud Credentials', tactic: 'Persistence' },
  'T1484.002': { name: 'Domain or Tenant Policy Modification: Trust Modification', tactic: 'Privilege Escalation' },
  'T1588.004': { name: 'Obtain Capabilities: Digital Certificates', tactic: 'Resource Development' },
  'T1587.003': { name: 'Develop Capabilities: Digital Certificates', tactic: 'Resource Development' }
};
export const TACTIC_ORDER = ['Resource Development', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Command and Control'];

// Columns every Defender rule projects, so one mapper turns any row into a hit.
const PROJECT = '| project Timestamp, DeviceName, AccountName, FileName, FolderPath, CommandLine, RegistryKey, SHA256, ReportId';
const proc = `extend AccountName = AccountName, CommandLine = ProcessCommandLine, RegistryKey = ""`;

// The rules. KQL looks back 1 day; the collector runs hourly, so every event is seen many times and the hit id
// (rule + device + time + report id) keeps one alert per event.
export const RULES = [
  { id: 'D1', source: 'defender', severity: 'high', mitre: ['T1552.004'],
    title: 'Private key exported to a file',
    what: 'certutil -exportPFX or PowerShell Export-PfxCertificate wrote a certificate with its private key to a file. Whoever holds that file can impersonate the certificate until it is revoked.',
    falsePositives: 'A planned migration or backup by the PKI team. Check the account and the change ticket; a key exported from a server by a user account is the case to chase.',
    response: ['Find the .pfx file (FolderPath) and who could read it; delete it once the owner confirms.', 'If the export was not planned: revoke the certificate (Revocations page) and renew it with a non-exportable key (Renewals page).', 'Check the account that ran it for other suspicious activity on the device timeline in Defender.'],
    kql: `union
  (DeviceProcessEvents | where Timestamp > ago(1d) | where FileName =~ "certutil.exe" and ProcessCommandLine contains "exportpfx" | ${proc}),
  (DeviceEvents | where Timestamp > ago(1d) | where ActionType == "PowerShellCommand" and AdditionalFields contains "Export-PfxCertificate"
     | extend AccountName = InitiatingProcessAccountName, CommandLine = tostring(parse_json(AdditionalFields).Command), RegistryKey = "")
${PROJECT}
| take 200` },
  { id: 'D2', source: 'defender', severity: 'critical', mitre: ['T1649', 'T1552.004'],
    title: 'Certificate theft or forgery tool',
    what: 'A command line that names a known certificate attack tool or module: Mimikatz crypto::, Certify, Certipy, SharpDPAPI certificates, ForgeCert. These steal private keys or request certificates that log on as someone else.',
    falsePositives: 'An authorised penetration test. Confirm the test window and the tester\'s account before closing.',
    response: ['Isolate the device (Defender, or the emergency path in Remediation 360) while you investigate.', 'List certificates issued in the last day by your CAs to the account or device (Issued certificates review) and revoke any it requested.', 'Reset the account\'s password and revoke its sessions; the stolen certificate keeps working until it is revoked.'],
    kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where ProcessCommandLine has_any ("crypto::capi", "crypto::cng", "crypto::certificates", "certipy", "Certify.exe", "SharpDPAPI", "ForgeCert")
| ${proc}
${PROJECT}
| take 200` },
  { id: 'D3', source: 'defender', severity: 'high', mitre: ['T1553.004'],
    title: 'Root certificate added to a trust store',
    what: 'A new certificate under SystemCertificates\\Root or AuthRoot in the registry. A rogue root lets an attacker sign code, or intercept TLS, and have this computer trust it.',
    falsePositives: 'Windows updating its roots (svchost and TrustedInstaller are left out), software installers that add their own root, and Group Policy deploying your internal root. Suppress a known installer with a reason.',
    response: ['Read the certificate thumbprint from RegistryKey and look it up: is it one of your CAs or a known vendor?', 'If not: remove it (certutil -delstore Root <thumbprint>), find what added it (InitiatingProcess in Defender), and check other computers for the same thumbprint.'],
    kql: `DeviceRegistryEvents
| where Timestamp > ago(1d)
| where ActionType in ("RegistryKeyCreated", "RegistryValueSet")
| where RegistryKey has @"\\SystemCertificates\\Root\\Certificates\\" or RegistryKey has @"\\SystemCertificates\\AuthRoot\\Certificates\\"
| where InitiatingProcessFileName !in~ ("svchost.exe", "TrustedInstaller.exe", "TiWorker.exe")
| extend AccountName = InitiatingProcessAccountName, FileName = InitiatingProcessFileName, FolderPath = InitiatingProcessFolderPath, CommandLine = InitiatingProcessCommandLine, SHA256 = InitiatingProcessSHA256
${PROJECT}
| take 200` },
  { id: 'D4', source: 'defender', severity: 'medium', mitre: ['T1552.004'],
    title: 'Certificate key file written (.pfx, .p12, .pvk)',
    what: 'A file that usually holds a private key was created. On a server or in a user\'s Downloads folder it often means a key is being copied off the machine.',
    falsePositives: 'Certificate requests and renewals done by hand, and backup software. Suppress a known folder per device with a reason.',
    response: ['Check who owns the file and whether a password protects it.', 'If the key should not leave the machine: delete the file and renew the certificate with a non-exportable key.'],
    kql: `DeviceFileEvents
| where Timestamp > ago(1d)
| where ActionType == "FileCreated"
| where FileName endswith ".pfx" or FileName endswith ".p12" or FileName endswith ".pvk"
| extend AccountName = InitiatingProcessAccountName, CommandLine = InitiatingProcessCommandLine, RegistryKey = ""
${PROJECT}
| take 200` },
  { id: 'D5', source: 'defender', severity: 'high', mitre: ['T1105', 'T1140'],
    title: 'certutil used to download or decode a file',
    what: 'certutil -urlcache, -verifyctl or -decode: the certificate tool used as a downloader or to unpack an encoded payload, a common step after initial access.',
    falsePositives: 'Rare. Some admin scripts fetch CRLs with -urlcache; those name a CRL or .crt address.',
    response: ['Read CommandLine for the address and the output file; get the file\'s hash from Defender and check its reputation.', 'If it is not a CRL or CA certificate: isolate the device and collect an investigation package.'],
    kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("urlcache", "verifyctl", "-decode", "/decode")
| where not(ProcessCommandLine has_any (".crl", ".crt"))
| ${proc}
${PROJECT}
| take 200` },
  { id: 'E1', source: 'entra', severity: 'medium', mitre: ['T1098.001'],
    title: 'New secret or certificate on an Entra app or service principal',
    what: 'Someone added a client secret or certificate to an app registration or a service principal. With it they can sign in as that app, with all its API permissions, and it survives a password reset of any user.',
    falsePositives: 'Planned rotation before a secret expires (Secrets page shows which are due). A credential on a service principal (not the app registration) is unusual and rated high.',
    response: ['Ask the app owner whether they rotated it; match the time to a change ticket.', 'If not planned: delete the new credential in Entra (App registrations > Certificates & secrets), review the app\'s sign-ins for the last day, and check what the initiating account did.'],
    audit: /certificates and secrets management|add service principal credentials|update service principal.*credential/i },
  { id: 'E2', source: 'entra', severity: 'high', mitre: ['T1484.002'],
    title: 'Domain federation or authentication changed',
    what: 'A domain was switched to federated, or its federation settings (including the token-signing certificate) were changed. An attacker who controls the token-signing certificate can sign in as anyone in that domain.',
    falsePositives: 'A planned move to or from AD FS or another identity provider. These are rare and always have a change ticket.',
    response: ['Confirm the change with the identity team.', 'If not planned: set the domain back to managed, revoke all sessions for its users, and review recent sign-ins that came through federation.'],
    audit: /set domain authentication|set federation settings on domain/i },
  { id: 'I1', source: 'inventory', severity: 'high', mitre: ['T1588.004', 'T1587.003'],
    title: 'Public certificate for your domain that nobody accounts for',
    what: 'Certificate Transparency shows a live public certificate for one of your domains that no collector finds installed, or that a CA you do not use issued. It can be a forgotten service, or someone who got a certificate for your name to phish or intercept.',
    falsePositives: 'A SaaS provider or CDN that issues certificates for your domain on your behalf. Add its CA to the expected issuers, or suppress with a reason.',
    response: ['Open the certificate on Discovery and read the issuer and names.', 'Ask the domain owners who requested it. If nobody did: ask the CA to revoke it (each CA has a problem-report address) and check DNS CAA records.'] },
  { id: 'I2', source: 'inventory', severity: 'medium', mitre: ['T1098.001'],
    title: 'Entra app credential created in the last 7 days',
    what: 'The Entra collector found a secret or certificate created on an app registration in the last 7 days. This is the fallback for rule E1 while the audit log permission is not granted; it hides itself once E1 runs.',
    falsePositives: 'Planned rotation.',
    response: ['Ask the app owner whether they added it; if not, delete it in Entra and review the app\'s sign-ins.'] }
];
const RULE_BY_ID = Object.fromEntries(RULES.map(r => [r.id, r]));

// ---- helpers ----
const str = (v, n = 500) => (v === null || v === undefined ? '' : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n));
const iso = v => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);
const hash = (...parts) => createHash('sha256').update(parts.map(p => String(p ?? '')).join('|')).digest('hex').slice(0, 24);
function tokenRoles(token) {
  try { const r = JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8')).roles; return Array.isArray(r) ? r : []; } catch { return []; }
}

// One Defender result row -> one hit (known columns only, bounded).
export function hitFromRow(rule, row) {
  const at = iso(row.Timestamp);
  if (!at) return null;
  const device = str(row.DeviceName, 200), account = str(row.AccountName, 200);
  const evidence = Object.fromEntries([['Time', at], ['Device', device], ['Account', account], ['File', str(row.FileName, 260)], ['Folder', str(row.FolderPath, 500)],
    ['Command line', str(row.CommandLine, 1000)], ['Registry key', str(row.RegistryKey, 500)], ['SHA-256', /^[0-9a-f]{64}$/i.test(row.SHA256 || '') ? row.SHA256.toLowerCase() : ''],
    ['Defender report id', str(row.ReportId, 40)]].filter(([, v]) => v));
  return { id: hash(rule.id, device, at, row.ReportId, row.CommandLine, row.RegistryKey, row.FolderPath), ruleId: rule.id, at,
    entity: { kind: 'device', name: device || '(unknown device)' }, actor: account || null,
    summary: str(row.CommandLine || row.RegistryKey || `${row.FolderPath || ''}${row.FileName ? `\\${row.FileName}` : ''}`, 300), evidence };
}

// One Entra directoryAudit entry -> a hit for the first entra rule whose pattern matches its activity.
export function hitFromAudit(entry) {
  const activity = str(entry?.activityDisplayName, 200);
  const rule = RULES.find(r => r.source === 'entra' && r.audit.test(activity));
  const at = iso(entry?.activityDateTime);
  if (!rule || !at || entry.result === 'failure') return null;
  const by = entry.initiatedBy?.user?.userPrincipalName || entry.initiatedBy?.app?.displayName || entry.initiatedBy?.app?.servicePrincipalName || '';
  const target = (entry.targetResources || [])[0] || {};
  const sp = /service principal/i.test(activity) || target.type === 'ServicePrincipal';
  const name = str(target.displayName || target.userPrincipalName || target.id, 300) || '(unknown)';
  return { id: hash(rule.id, entry.id || '', at, name), ruleId: rule.id, at, severity: rule.id === 'E1' && sp ? 'high' : undefined,
    entity: { kind: rule.id === 'E2' ? 'domain' : 'app', name }, actor: str(by, 200) || null, summary: `${activity}: ${name}`,
    evidence: Object.fromEntries([['Time', at], ['Activity', activity], ['Target', name], ['Target type', str(target.type, 60)], ['Initiated by', str(by, 200)],
      ['Correlation id', str(entry.correlationId, 60)], ['Audit id', str(entry.id, 100)]].filter(([, v]) => v)) };
}

// ---- the collector ----
async function graphToken(fetchImpl, s) {
  const res = await fetchImpl(`https://login.microsoftonline.com/${encodeURIComponent(s.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: s.clientId, client_secret: s.clientSecret, scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials' }) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`sign-in for Microsoft Graph failed: HTTP ${res.status} ${str(body.error, 100)} ${str(String(body.error_description || '').split('\n')[0], 200)}`.trim());
  return body.access_token;
}
async function graphCall(fetchImpl, token, url, init = {}) {
  const res = await fetchImpl(url, { ...init, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(init.headers || {}) } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = new Error(`HTTP ${res.status}${body?.error?.message ? `: ${str(body.error.message, 300)}` : ''}`);
    e.status = res.status;
    throw e;
  }
  return body;
}

export async function collectDetections({ env = process.env, now = () => new Date(), fetchImpl = fetch, host = env.C360_HOST || 'c360-host' } = {}) {
  const ranAt = now().toISOString();
  const envelope = { schema: ENVELOPE_SCHEMA, collector: DETECTIONS_COLLECTOR, host, collectedAt: ranAt, certificates: [], keys: [], errors: [],
    detections: { runs: [], hits: [] } };
  const run = (rule, fields) => envelope.detections.runs.push({ ruleId: rule.id, ranAt, ...fields });
  const cloud = RULES.filter(r => r.source !== 'inventory');
  const s = entraSettings(env);
  if (s.mode === 'sample') { for (const r of cloud) run(r, { state: 'off', message: 'No tenant set (F360_TENANT_ID): only the inventory rules run.' }); return envelope; }
  if (s.mode !== 'secret' && s.mode !== 'token') {
    envelope.errors.push(`Detections need the collector app's sign-in: ${s.problems.join('; ')}`);
    for (const r of cloud) run(r, { state: 'error', message: 'The collector app sign-in is incomplete (see Collectors).' });
    return envelope;
  }
  const scrub = m => (s.clientSecret ? String(m).split(s.clientSecret).join('***') : String(m));
  let token;
  try { token = s.mode === 'token' ? s.token : await graphToken(fetchImpl, s); }
  catch (err) { envelope.errors.push(scrub(err.message)); for (const r of cloud) run(r, { state: 'error', message: 'Sign-in to Microsoft Graph failed (see Collectors).' }); return envelope; }
  const roles = tokenRoles(token);
  const need = src => `The collector app does not have the Graph permission ${PERMISSION[src]} yet. Grant it with ${GRANT_SCRIPT} -Apply on the Docker host.`;
  // Defender advanced hunting, one query per rule.
  for (const rule of cloud.filter(r => r.source === 'defender')) {
    if (s.mode === 'secret' && !roles.includes(PERMISSION.defender)) { run(rule, { state: 'permission', message: need('defender') }); continue; }
    try {
      const body = await graphCall(fetchImpl, token, `${GRAPH}/security/runHuntingQuery`, { method: 'POST', body: JSON.stringify({ Query: rule.kql }) });
      const rows = Array.isArray(body.results) ? body.results : [];
      const hits = rows.map(row => hitFromRow(rule, row)).filter(Boolean);
      envelope.detections.hits.push(...hits);
      run(rule, { state: 'ok', rows: rows.length, hits: hits.length });
    } catch (err) {
      const msg = err.status === 403 ? need('defender') : err.status === 400 ? `Defender refused the query: ${scrub(err.message)}` : scrub(err.message);
      run(rule, { state: err.status === 403 ? 'permission' : 'error', message: msg.slice(0, 500) });
    }
  }
  // Entra audit log, last day, application and directory management only; the rules sort the entries.
  const entraRules = cloud.filter(r => r.source === 'entra');
  if (s.mode === 'secret' && !roles.includes(PERMISSION.entra)) { for (const r of entraRules) run(r, { state: 'permission', message: need('entra') }); }
  else {
    try {
      const since = new Date(now().getTime() - DAY).toISOString();
      const filter = `activityDateTime ge ${since} and (category eq 'ApplicationManagement' or category eq 'DirectoryManagement')`;
      let url = `${GRAPH}/auditLogs/directoryAudits?$filter=${encodeURIComponent(filter)}&$top=500`;
      const entries = [];
      for (let page = 0; url && page < 10; page++) {
        const body = await graphCall(fetchImpl, token, url);
        entries.push(...(Array.isArray(body.value) ? body.value : []));
        const next = body['@odata.nextLink'];
        url = typeof next === 'string' && next.startsWith(`${GRAPH}/auditLogs/`) ? next : null;
      }
      const hits = entries.map(hitFromAudit).filter(Boolean);
      envelope.detections.hits.push(...hits);
      for (const r of entraRules) run(r, { state: 'ok', rows: entries.length, hits: hits.filter(h => h.ruleId === r.id).length });
    } catch (err) {
      const msg = err.status === 403 ? need('entra') : scrub(err.message);
      for (const r of entraRules) run(r, { state: err.status === 403 ? 'permission' : 'error', message: msg.slice(0, 500) });
    }
  }
  return envelope;
}

// ---- rules on c360's own inventory (run when the inventory is built) ----
export function inventoryHits(inv, now = new Date(), { e1Running = false } = {}) {
  const hits = [];
  const at = inv?.generatedAt || now.toISOString();
  for (const c of inv?.certificates || []) {
    if (!c.shadow?.length || c.daysRemaining < 0 || c.status === 'Revoked') continue;
    const name = c.commonName || c.subject || c.id;
    hits.push({ id: hash('I1', c.id), ruleId: 'I1', at: iso(c.notBefore) || at, entity: { kind: 'certificate', name }, actor: c.issuer || null,
      summary: `${name}: ${c.shadow.join('; ')}`.slice(0, 300),
      evidence: Object.fromEntries([['Certificate', name], ['DNS names', (c.dnsNames || []).slice(0, 10).join(', ')], ['Issuer', c.issuer], ['Valid from', c.notBefore], ['Expires', c.notAfter],
        ['Why', c.shadow.join('; ')], ['SHA-256', c.sha256], ['c360 id', c.id]].filter(([, v]) => v)) });
  }
  if (!e1Running) {
    for (const c of inv?.entraCredentials || []) {
      if (c.sample || !c.createdAt || now.getTime() - Date.parse(c.createdAt) > 7 * DAY || Date.parse(c.createdAt) > now.getTime() + DAY) continue;
      const app = c.app?.name || c.app?.appId || '(unknown app)';
      hits.push({ id: hash('I2', c.id), ruleId: 'I2', at: c.createdAt, entity: { kind: 'app', name: app }, actor: null,
        summary: `${c.type} "${c.name || c.keyId || ''}" created on ${app}`,
        evidence: Object.fromEntries([['App', app], ['App id', c.app?.appId], ['Credential', c.name], ['Type', c.type], ['Created', c.createdAt], ['Expires', c.expiresAt], ['Key id', c.keyId]].filter(([, v]) => v)) });
    }
  }
  return hits;
}

// The detections envelope from the inbox, validated and bounded (the newest one wins).
export function cleanDetections(envelopes) {
  const list = (envelopes || []).filter(e => e?.collector === DETECTIONS_COLLECTOR && e.detections && typeof e.detections === 'object')
    .sort((a, b) => Date.parse(b.collectedAt) - Date.parse(a.collectedAt));
  const e = list[0];
  if (!e) return null;
  const runs = (Array.isArray(e.detections.runs) ? e.detections.runs : []).filter(r => RULE_BY_ID[r?.ruleId])
    .map(r => ({ ruleId: r.ruleId, ranAt: iso(r.ranAt), state: ['ok', 'permission', 'error', 'off'].includes(r.state) ? r.state : 'error',
      rows: Number.isFinite(r.rows) ? r.rows : null, hits: Number.isFinite(r.hits) ? r.hits : null, message: str(r.message, 500) || null }));
  const hits = (Array.isArray(e.detections.hits) ? e.detections.hits : []).slice(0, 5000).filter(h => RULE_BY_ID[h?.ruleId] && /^[0-9a-f]{24}$/.test(h.id) && iso(h.at))
    .map(h => ({ id: h.id, ruleId: h.ruleId, at: iso(h.at), severity: SEVERITIES.includes(h.severity) ? h.severity : undefined,
      entity: { kind: str(h.entity?.kind, 20) || 'device', name: str(h.entity?.name, 300) || '(unknown)' }, actor: str(h.actor, 200) || null, summary: str(h.summary, 300),
      evidence: Object.fromEntries(Object.entries(h.evidence && typeof h.evidence === 'object' ? h.evidence : {}).slice(0, 20).map(([k, v]) => [str(k, 40), str(v, 1000)])) }));
  return { host: e.host, collectedAt: e.collectedAt, runs, hits, sample: e.sample === true };
}

// ---- triage state: alert status and notes, suppressions ----
const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
function writeJson(file, value) { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(`${file}.tmp`, JSON.stringify(value)); renameSync(`${file}.tmp`, file); }
function fail(message, status = 400) { const e = new Error(message); e.status = status; return e; }
const KEEP_DAYS = 90, MAX_ALERTS = 3000;

export function suppressionMatches(s, alert, now = new Date()) {
  return s.ruleId === alert.ruleId && s.entity === alert.entity.name && (!s.until || Date.parse(s.until) > now.getTime());
}

export function createDetectionStore(dir, { now = () => new Date() } = {}) {
  const file = path.join(dir, 'detections.json');
  let state = readJson(file) || { alerts: {}, suppressions: [] };
  state.alerts ||= {}; state.suppressions ||= [];
  const save = () => writeJson(file, state);
  return {
    file,
    // New hits become alerts (status New); hits already known keep their triage. Old closed alerts age out.
    sync(hits) {
      let changed = false;
      const t = now();
      for (const h of hits) {
        const cur = state.alerts[h.id];
        if (!cur) { state.alerts[h.id] = { ...h, firstSeen: t.toISOString(), lastSeen: t.toISOString(), status: 'New', note: '', history: [] }; changed = true; }
        else if (t.getTime() - Date.parse(cur.lastSeen) > 3600_000) { state.alerts[h.id] = { ...cur, lastSeen: t.toISOString() }; changed = true; }
      }
      const cutoff = t.getTime() - KEEP_DAYS * DAY;
      for (const [id, a] of Object.entries(state.alerts)) if (Date.parse(a.at) < cutoff && a.status !== 'New' && a.status !== 'Investigating') { delete state.alerts[id]; changed = true; }
      const ids = Object.keys(state.alerts);
      if (ids.length > MAX_ALERTS) { ids.sort((a, b) => Date.parse(state.alerts[a].at) - Date.parse(state.alerts[b].at)).slice(0, ids.length - MAX_ALERTS).forEach(id => delete state.alerts[id]); changed = true; }
      if (changed) save();
    },
    update(id, body, who) {
      const a = state.alerts[id];
      if (!a) throw fail('no such alert', 404);
      const status = body.status === undefined ? a.status : String(body.status);
      if (!ALERT_STATUSES.includes(status)) throw fail(`status must be one of ${ALERT_STATUSES.join(', ')}`);
      const note = body.note === undefined ? a.note : str(body.note, 1000);
      if ((status === 'False positive' || status === 'Resolved') && !note) throw fail(`${status} needs a note: what you checked and what you found`);
      if (status === a.status && note === a.note) return a;
      state.alerts[id] = { ...a, status, note, history: [...a.history, { at: now().toISOString(), by: str(who, 200), status, note }].slice(-50) };
      save();
      return state.alerts[id];
    },
    suppress(body, who) {
      const a = state.alerts[String(body.alertId || '')];
      if (!a) throw fail('no such alert', 404);
      const reason = str(body.reason, 500);
      if (reason.length < 10) throw fail('A suppression needs a reason (at least 10 characters): why this is expected and who said so');
      const days = body.days === undefined || body.days === null || body.days === '' ? 90 : Number(body.days);
      if (!Number.isInteger(days) || days < 1 || days > 365) throw fail('days must be a whole number from 1 to 365');
      const s = { id: hash('sup', a.ruleId, a.entity.name, now().toISOString()), ruleId: a.ruleId, entity: a.entity.name, reason, by: str(who, 200),
        at: now().toISOString(), until: new Date(now().getTime() + days * DAY).toISOString(), fromAlert: a.id };
      state.suppressions = [...state.suppressions.filter(x => !(x.ruleId === s.ruleId && x.entity === s.entity)), s];
      save();
      return s;
    },
    removeSuppression(id) {
      const before = state.suppressions.length;
      state.suppressions = state.suppressions.filter(s => s.id !== id);
      if (state.suppressions.length === before) throw fail('no such suppression', 404);
      save();
      return { removed: id };
    },
    state: () => state
  };
}

// Everything the Detections page shows, from the latest collector run, the inventory rules and the triage state.
export function detectionsView({ collected, store, now = new Date() }) {
  const st = store.state();
  const runs = new Map((collected?.runs || []).map(r => [r.ruleId, r]));
  const active = st.suppressions.filter(s => !s.until || Date.parse(s.until) > now.getTime());
  const alerts = Object.values(st.alerts).map(a => {
    const rule = RULE_BY_ID[a.ruleId];
    const sup = active.find(s => suppressionMatches(s, a, now));
    return { ...a, severity: a.severity || rule.severity, rule: rule.title, mitre: rule.mitre, source: rule.source, suppressed: sup ? sup.id : null };
  }).sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity) || Date.parse(y.at) - Date.parse(x.at));
  const thirty = now.getTime() - 30 * DAY;
  const rules = RULES.map(r => {
    const run = r.source === 'inventory' ? { state: 'ok', ranAt: null, message: null } : (runs.get(r.id) || { state: 'off', message: 'Not run yet: the detections collector runs with the hourly collection (or press Run collectors now on Collectors).' });
    const mine = alerts.filter(a => a.ruleId === r.id);
    return { id: r.id, title: r.title, source: r.source, severity: r.severity, mitre: r.mitre.map(id => ({ id, ...TECHNIQUES[id] })), what: r.what, falsePositives: r.falsePositives,
      response: r.response, kql: r.kql || null, permission: PERMISSION[r.source] || null, run,
      alerts30: mine.filter(a => Date.parse(a.at) >= thirty).length, suppressions: active.filter(s => s.ruleId === r.id).length };
  });
  // ATT&CK coverage: each technique, the rules that cover it, and whether one of them is actually running.
  const coverage = Object.entries(TECHNIQUES).map(([id, t]) => {
    const by = rules.filter(r => r.mitre.some(m => m.id === id));
    return { id, ...t, rules: by.map(r => r.id), running: by.some(r => r.run.state === 'ok') };
  }).sort((a, b) => TACTIC_ORDER.indexOf(a.tactic) - TACTIC_ORDER.indexOf(b.tactic) || a.id.localeCompare(b.id));
  const open = alerts.filter(a => !a.suppressed && (a.status === 'New' || a.status === 'Investigating'));
  return {
    generatedAt: now.toISOString(), collectedAt: collected?.collectedAt || null, collectedOn: collected?.host || null, grantScript: GRANT_SCRIPT,
    summary: { open: open.length, new: open.filter(a => a.status === 'New').length, highOrCritical: open.filter(a => a.severity === 'critical' || a.severity === 'high').length,
      rules: rules.length, running: rules.filter(r => r.run.state === 'ok').length, needPermission: rules.filter(r => r.run.state === 'permission').length,
      failing: rules.filter(r => r.run.state === 'error').length, techniques: coverage.length, techniquesRunning: coverage.filter(c => c.running).length,
      suppressed: alerts.filter(a => a.suppressed).length },
    alerts, rules, coverage, suppressions: active
  };
}
