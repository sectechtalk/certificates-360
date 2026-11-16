// Entra tenant collector: app client secrets, app certificates and SAML signing certificates with their expiry.
// The scan itself is the shared package @sectechtalk/f360-collector (vendored in vendor/, the same code f-360 uses).
// Read-only: Microsoft Graph GET requests with Application.Read.All + Directory.Read.All. Graph never returns secret
// values and the package drops certificate bodies, so no output holds secret material.
//
// Sign-in comes from the environment (never from the image or the repo):
//   F360_TENANT_ID, F360_CLIENT_ID          Directory (tenant) ID and the app registration's client ID (.env)
//   F360_CLIENT_SECRET or F360_CLIENT_SECRET_FILE   the client secret, or a file holding it (Docker secret)
// With no tenant set, the collector shows the package's fictional sample tenant, marked as sample everywhere.
import { readFileSync, mkdirSync, writeFileSync, renameSync } from 'node:fs';
import path from 'node:path';

const ENVELOPE_SCHEMA = 'c360.envelope/1';   // same as model.mjs (not imported: model.mjs imports this file)

export const ENTRA_COLLECTOR = 'entra';
export const CREDENTIAL_TYPES = ['app-client-secret', 'app-certificate', 'saml-signing-certificate'];
const STATUSES = ['expired', 'expiring', 'ok', 'unknown'];

// Which sign-in the environment allows: 'secret', 'token', or 'sample' (nothing set). Missing pieces are reported.
export function entraSettings(env = process.env) {
  const tenantId = String(env.F360_TENANT_ID || '').trim();
  const clientId = String(env.F360_CLIENT_ID || '').trim();
  let clientSecret = String(env.F360_CLIENT_SECRET || '');
  const problems = [];
  if (!clientSecret && env.F360_CLIENT_SECRET_FILE) {
    try { clientSecret = readFileSync(env.F360_CLIENT_SECRET_FILE, 'utf8'); }
    catch (err) { if (err.code !== 'ENOENT') problems.push(`can't read F360_CLIENT_SECRET_FILE (${err.code || 'error'})`); }
  }
  clientSecret = clientSecret.trim();
  if (!tenantId) return { mode: 'sample', problems };
  if (env.F360_GRAPH_TOKEN) return { mode: 'token', tenantId, token: env.F360_GRAPH_TOKEN, problems };
  if (!clientId) problems.push('F360_CLIENT_ID is not set');
  if (!clientSecret) problems.push('no client secret (F360_CLIENT_SECRET, or the file F360_CLIENT_SECRET_FILE is empty)');
  if (problems.length) return { mode: 'incomplete', tenantId, problems };
  return { mode: 'secret', tenantId, clientId, clientSecret, problems };
}

// One credential item from contract f360.federation-credentials v1, reduced to known fields, bounded, and with links
// only to the Entra admin center. item.id is the upsert key.
const str = (v, n) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
const iso = v => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);
export function cleanCredential(item) {
  if (!item || typeof item !== 'object' || !/^f360:[\w.:@/-]{1,400}$/.test(String(item.id || ''))) return null;
  if (!CREDENTIAL_TYPES.includes(item.type)) return null;
  const app = item.app || {}, tenant = item.tenant || {};
  return {
    id: String(item.id),
    type: item.type,
    name: str(item.name, 300),
    status: STATUSES.includes(item.status) ? item.status : 'unknown',
    daysLeft: Number.isFinite(item.daysLeft) ? Math.trunc(item.daysLeft) : null,
    expiresAt: iso(item.expiresAt),
    createdAt: iso(item.createdAt),
    thumbprint: /^[0-9A-Fa-f]{40}$/.test(String(item.thumbprint || '')) ? String(item.thumbprint).toUpperCase() : null,
    keyId: str(item.keyId, 100),
    observedAt: iso(item.observedAt),
    example: item.example === true,
    app: { name: str(app.name, 300), protocol: str(app.protocol, 20), owner: str(app.owner, 300), appId: str(app.appId, 100),
      servicePrincipalId: str(app.servicePrincipalId, 100), missingFromTenant: app.missingFromTenant === true },
    tenant: { id: str(tenant.id, 200), name: str(tenant.name, 300), domain: str(tenant.domain, 300) },
    manageUrl: /^https:\/\/entra\.microsoft\.com\/#view\/[\w/~.-]+$/.test(String(item.manageUrl || '')) ? item.manageUrl : null
  };
}

// Status and days left again at build time, so a scan from last night still counts days correctly today.
const DAY = 24 * 60 * 60 * 1000;
export function credentialNow(c, now = new Date(), expiringDays = 30) {
  if (!c.expiresAt) return { ...c, status: 'unknown', daysLeft: null };
  const d = Math.floor((Date.parse(c.expiresAt) - now.getTime()) / DAY);
  return { ...c, daysLeft: d, status: d < 0 ? 'expired' : d <= expiringDays ? 'expiring' : 'ok' };
}

// Runs one scan and returns a c360 envelope. lib is injectable for tests.
export async function collectEntra({ env = process.env, now = () => new Date(), lib, host = env.C360_HOST || 'c360-host' } = {}) {
  const f360 = lib || await import('@sectechtalk/f360-collector');
  const settings = entraSettings(env);
  const envelope = { schema: ENVELOPE_SCHEMA, collector: ENTRA_COLLECTOR, host, collectedAt: now().toISOString(),
    certificates: [], keys: [], credentials: [], errors: [...settings.problems], sample: false, tenant: null };
  try {
    let credentials;
    if (settings.mode === 'sample') {
      credentials = f360.credentialsFromSnapshot(f360.entraToSnapshot(f360.makeSampleEntraExport()), { now: now() });
      envelope.sample = true;
    } else if (settings.mode === 'incomplete') {
      return envelope;
    } else {
      const auth = settings.mode === 'token' ? { tenantId: settings.tenantId, token: settings.token }
        : { tenantId: settings.tenantId, clientId: settings.clientId, clientSecret: settings.clientSecret };
      ({ credentials } = await f360.scanEntraTenant(auth, { onProgress: m => console.error(`entra: ${m}`) }));
    }
    envelope.credentials = (credentials.items || []).map(cleanCredential).filter(Boolean);
    const t = envelope.credentials.find(c => c.tenant.id || c.tenant.name)?.tenant;
    envelope.tenant = t ? { id: t.id, name: t.name, domain: t.domain } : (settings.tenantId ? { id: settings.tenantId, name: null, domain: null } : null);
  } catch (err) {
    // Never echo the secret: the package's messages carry Graph error text only; strip anything that looks like it anyway.
    let msg = String(err?.message || err);
    if (settings.clientSecret) msg = msg.split(settings.clientSecret).join('***');
    envelope.errors.push(`Entra scan failed: ${msg.slice(0, 500)}`);
  }
  return envelope;
}

// Writes entra-<host>.json into the inbox via a temp file, like Write-C360Envelope.
export function writeEnvelope(envelope, inboxDir) {
  mkdirSync(inboxDir, { recursive: true });
  const name = `${envelope.collector}-${envelope.host}.json`, tmp = path.join(inboxDir, `.${name}.tmp`);
  writeFileSync(tmp, JSON.stringify(envelope));
  renameSync(tmp, path.join(inboxDir, name));
  return path.join(inboxDir, name);
}

// Summary tiles for the Entra apps page.
export function summarizeCredentials(list) {
  const by = { expired: 0, expiring: 0, ok: 0, unknown: 0 };
  for (const c of list) by[c.status]++;
  return { total: list.length, ...by, apps: new Set(list.map(c => c.app.appId || c.app.name)).size,
    byType: Object.fromEntries(CREDENTIAL_TYPES.map(t => [t, list.filter(c => c.type === t).length])) };
}
