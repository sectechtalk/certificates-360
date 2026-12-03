// Google Cloud collector: certificates in Certificate Manager and in load balancer SSL certificates (Compute Engine),
// and the NAMES and dates of Secret Manager secrets, in the projects you list. Also reads the Admin Activity audit log
// (Cloud Logging) for the Detections page.
// Read-only: list calls only. It never calls secrets.versions.access (the call that returns a secret value); the
// service account tools/Connect-C360Gcp.ps1 creates has viewer roles that cannot read a secret value.
//
// Cost: listing Certificate Manager certificates, SSL certificates, Secret Manager secrets and versions, and reading
// Admin Activity audit logs is free (Secret Manager bills only for stored versions and for reading values). No billing
// account is needed: each call names the project it reads (x-goog-user-project), so a project where an API is turned
// off simply has nothing of that kind, and c360 notes it instead of failing.
//
// Settings (environment, from .env):
//   C360_GCP_KEY_FILE    the service account key JSON (Docker secret gcp_collector, written by
//                        scripts/Initialize-C360Host.ps1 from the vault secret gcp-c360-collector). Empty = collector off.
//   C360_GCP_PROJECTS    project IDs, comma-separated. Empty = the key's own project.
//   C360_GCP_LOCATIONS   Certificate Manager locations, comma-separated (default: global).
import { createSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pemToDerB64 } from './aws.mjs';

const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const GCP_COLLECTOR = 'gcpcloud';
export const GCP_SETUP = 'tools/Connect-C360Gcp.ps1';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const LOCATION = /^(global|[a-z]+-[a-z]+\d{1,2})$/;
const str = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
const iso = v => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);
const list = v => [...new Set(String(v || '').split(/[,;\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean))];

export function gcpSettings(env = process.env) {
  const problems = [];
  let key = null;
  if (env.C360_GCP_KEY_FILE) {
    let text = '';
    try { text = readFileSync(env.C360_GCP_KEY_FILE, 'utf8').trim(); } catch (err) { if (err.code !== 'ENOENT') problems.push(`can't read C360_GCP_KEY_FILE (${err.code || 'error'})`); }
    if (text) {
      try { key = JSON.parse(text); } catch { problems.push('C360_GCP_KEY_FILE is not a service account key (JSON)'); }
    }
  }
  const projects = list(env.C360_GCP_PROJECTS).filter(p => PROJECT.test(p));
  const locations = list(env.C360_GCP_LOCATIONS || 'global').filter(l => LOCATION.test(l));
  if (!key && !projects.length && !problems.length) return { mode: 'off', projects, locations, problems };
  if (key && (key.type !== 'service_account' || !key.client_email || !key.private_key)) problems.push('the key file is not a service account key (type service_account with client_email and private_key)');
  if (!key && !problems.length) problems.push(`no service account key yet (run ${GCP_SETUP} -Apply on the Docker host)`);
  if (problems.length) return { mode: 'incomplete', projects, locations, problems };
  if (!projects.length && PROJECT.test(String(key.project_id || ''))) projects.push(key.project_id);
  if (!projects.length) return { mode: 'incomplete', projects, locations, problems: ['no project: set C360_GCP_PROJECTS'] };
  return { mode: 'key', projects, locations, clientEmail: key.client_email, privateKey: key.private_key, keyId: key.private_key_id || null, problems };
}

// OAuth 2.0 token for a service account: a JWT signed with its private key (RS256), exchanged at Google's token URL.
export async function gcpToken(fetchImpl, s, now = new Date()) {
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const iat = Math.floor(now.getTime() / 1000);
  const unsigned = `${b64({ alg: 'RS256', typ: 'JWT', ...(s.keyId ? { kid: s.keyId } : {}) })}.${b64({ iss: s.clientEmail, scope: 'https://www.googleapis.com/auth/cloud-platform', aud: TOKEN_URL, iat, exp: iat + 3600 })}`;
  const sig = createSign('RSA-SHA256').update(unsigned).sign(s.privateKey).toString('base64url');
  const res = await fetchImpl(TOKEN_URL, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${sig}` }) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`Google sign-in failed: HTTP ${res.status} ${str(body.error, 100) || ''} ${str(body.error_description, 200) || ''}`.trim()
    + (body.error === 'invalid_grant' ? ` (the service account key was deleted or disabled: run ${GCP_SETUP} -Apply -NewKey on the Docker host)` : ''));
  return body.access_token;
}

// One Google API call. Errors carry .status, .reason (e.g. SERVICE_DISABLED) and a plain message.
export async function gcpCall(fetchImpl, token, url, init = {}, project = null) {
  let res;
  try { res = await fetchImpl(url, { ...init, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(project ? { 'x-goog-user-project': project } : {}), ...(init.headers || {}) } }); }
  catch (e) { const err = new Error(`network error ${e?.cause?.code || e?.code || String(e?.message || e)}`); err.status = 0; throw err; }
  const body = await res.json().catch(() => ({}));
  if (res.ok) return body;
  const details = Array.isArray(body?.error?.details) ? body.error.details : [];
  const reason = details.map(d => d?.reason).find(Boolean) || (/has not been used in project|is disabled/i.test(body?.error?.message || '') ? 'SERVICE_DISABLED' : null) || str(body?.error?.status, 60);
  const err = new Error(`HTTP ${res.status}${body?.error?.message ? `: ${str(body.error.message, 300)}` : ''}`);
  err.status = res.status; err.reason = reason;
  throw err;
}
function explain(what, project, err) {
  if (err.reason === 'SERVICE_DISABLED') return `${what} (${project}): the API is turned off in this project (turn on the Cloud Logging API there; it is on by default).`;
  if (err.status === 403) return `${what} (${project}): permission denied. Run ${GCP_SETUP} -Apply on the Docker host to give the c360 service account its viewer roles again.`;
  return `${what} (${project}): ${err.message}`;
}

async function pages(fetchImpl, token, base, field, project, max = 20) {
  const out = [];
  let next = '';
  for (let i = 0; i < max; i++) {
    const body = await gcpCall(fetchImpl, token, `${base}${base.includes('?') ? '&' : '?'}${next ? `pageToken=${encodeURIComponent(next)}` : ''}`, {}, project);
    out.push(...(Array.isArray(body[field]) ? body[field] : []));
    next = body.nextPageToken;
    if (!next) break;
  }
  return out;
}
const shortName = n => String(n || '').split('/').pop();

async function certificateManager(ctx, project, envelope) {
  for (const loc of ctx.s.locations) {
    const items = await pages(ctx.fetchImpl, ctx.token, `https://certificatemanager.googleapis.com/v1/projects/${project}/locations/${loc}/certificates?pageSize=200`, 'certificates', project);
    for (const c of items.slice(0, 2000)) {
      const der = pemToDerB64(c.pemCertificate);
      if (!der) { if (c.managed) envelope.gcp.pending++; continue; }   // a Google-managed certificate still being issued
      envelope.certificates.push({ der, location: `Certificate Manager ${project}/${loc}: ${shortName(c.name)}`, target: `Google Cloud ${project}` });
      envelope.gcp.certificateManager.push({ name: str(c.name, 300), managed: Boolean(c.managed), state: str(c.managed?.state, 40), scope: str(c.scope, 40) });
    }
  }
}

async function sslCertificates(ctx, project, envelope) {
  let body;
  body = await gcpCall(ctx.fetchImpl, ctx.token, `https://compute.googleapis.com/compute/v1/projects/${project}/aggregated/sslCertificates?maxResults=500`, {}, project);
  for (const [scope, v] of Object.entries(body.items || {})) {
    for (const c of Array.isArray(v?.sslCertificates) ? v.sslCertificates : []) {
      const der = pemToDerB64(c.certificate);
      if (!der) continue;
      envelope.certificates.push({ der, location: `Load balancer SSL certificate ${project}/${scope.replace(/^regions\//, '')}: ${str(c.name, 100)}`, target: `Google Cloud ${project}` });
    }
  }
}

async function secretManager(ctx, project, envelope) {
  const items = await pages(ctx.fetchImpl, ctx.token, `https://secretmanager.googleapis.com/v1/projects/${project}/secrets?pageSize=250`, 'secrets', project);
  for (const s of items.slice(0, 1000)) {
    const name = shortName(s.name);
    if (!name) continue;
    // The newest enabled version's creation time = when the value last changed. Listing versions never returns a value.
    let changed = null, versions = null;
    try {
      const v = await gcpCall(ctx.fetchImpl, ctx.token, `https://secretmanager.googleapis.com/v1/${s.name}/versions?pageSize=1&filter=${encodeURIComponent('state:ENABLED')}`, {}, project);
      changed = iso(v.versions?.[0]?.createTime); versions = Number.isFinite(v.totalSize) ? v.totalSize : null;
    } catch (err) { if (err.status !== 403) envelope.errors.push(explain('Secret Manager versions', project, err)); }
    const rotation = s.rotation?.nextRotationTime ? `rotation reminder, next ${iso(s.rotation.nextRotationTime)?.slice(0, 10)}` : 'no rotation reminder';
    envelope.secrets.push({ kind: 'gcp-secret', storeType: 'gcp-secretmanager', name: str(name, 300), store: `Google Secret Manager ${project}`, tenant: project, vault: project,
      location: `projects/${project}/secrets/${name}`, createdAt: iso(s.createTime), updatedAt: changed || iso(s.createTime), expiresAt: iso(s.expireTime),
      enabled: versions === 0 ? false : null, metadataKeys: Object.keys(s.labels || {}).slice(0, 20),
      note: str(`${rotation}${s.replication?.automatic ? '; automatic replication' : s.replication?.userManaged ? '; user-managed replication' : ''}${versions === 0 ? '; no enabled version' : ''}`, 300) });
  }
}

export async function collectGcp({ env = process.env, now = () => new Date(), fetchImpl = fetch, host = env.C360_HOST || 'c360-host' } = {}) {
  const envelope = { schema: ENVELOPE_SCHEMA, collector: GCP_COLLECTOR, host, collectedAt: now().toISOString(), certificates: [], keys: [], secrets: [], errors: [],
    gcp: { projects: [], certificateManager: [], pending: 0, apisOff: [] } };
  const s = gcpSettings(env);
  envelope.gcp.projects = s.projects;
  if (s.mode === 'off') return envelope;
  if (s.mode !== 'key') { envelope.errors.push(...s.problems); return envelope; }
  let token;
  try { token = await gcpToken(fetchImpl, s, now()); } catch (err) { envelope.errors.push(err.message); return envelope; }
  const ctx = { s, token, fetchImpl };
  for (const project of s.projects) {
    for (const [what, fn] of [['Certificate Manager', certificateManager], ['Load balancer SSL certificates', sslCertificates], ['Secret Manager', secretManager]]) {
      try { await fn(ctx, project, envelope); }
      catch (err) {
        if (err.reason === 'SERVICE_DISABLED') envelope.gcp.apisOff.push(`${what} (${project})`);   // API off = nothing of that kind there
        else envelope.errors.push(explain(what, project, err));
      }
    }
  }
  return envelope;
}

// ---- Admin Activity audit log (for the Detections page) ----
// Entries of the last `hours` hours whose methodName is one of `methods`, per project, newest first, at most 1,000.
export async function readAuditLogs({ env = process.env, now = () => new Date(), fetchImpl = fetch, methods = [], hours = 24 } = {}) {
  const s = gcpSettings(env);
  const out = { mode: s.mode, entries: [], errors: [], denied: false, problems: s.problems };
  if (s.mode !== 'key' || !methods.length) return out;
  let token;
  try { token = await gcpToken(fetchImpl, s, now()); } catch (err) { out.errors.push(err.message); return out; }
  const since = new Date(now().getTime() - hours * 3600_000).toISOString();
  for (const project of s.projects) {
    const filter = `logName="projects/${project}/logs/cloudaudit.googleapis.com%2Factivity" AND timestamp>="${since}" AND (${methods.map(m => `protoPayload.methodName="${m}"`).join(' OR ')})`;
    let pageToken;
    for (let page = 0; page < 4; page++) {
      let body;
      try {
        body = await gcpCall(fetchImpl, token, 'https://logging.googleapis.com/v2/entries:list', { method: 'POST',
          body: JSON.stringify({ resourceNames: [`projects/${project}`], filter, orderBy: 'timestamp desc', pageSize: 250, ...(pageToken ? { pageToken } : {}) }) }, project);
      } catch (err) {
        if (err.status === 403 && err.reason !== 'SERVICE_DISABLED') out.denied = true;
        out.errors.push(explain('Cloud Audit Logs', project, err));
        break;
      }
      for (const e of Array.isArray(body.entries) ? body.entries : []) out.entries.push({ ...e, project });
      pageToken = body.nextPageToken;
      if (!pageToken) break;
    }
  }
  return out;
}
