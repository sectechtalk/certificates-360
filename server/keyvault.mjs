// Azure Key Vault collector: the NAMES and dates of every secret, key and certificate in the vaults you list.
// Read-only and list-only: GET /secrets, /keys, /certificates on the Key Vault data plane. A list call never returns a
// secret value or private key; this collector never calls GET on a single secret.
//
// Settings (environment, from .env):
//   C360_KEYVAULTS     vault names, comma-separated (e.g. kv-app-prod,kv-app-dev). Empty = collector off.
//   Sign-in: the same app registration as the entra collector (F360_TENANT_ID, F360_CLIENT_ID, client secret file).
//   That app needs list access on each vault: the Azure role "Key Vault Reader" on the vault (RBAC vaults), or an
//   access policy with only List on secrets, keys and certificates (access-policy vaults).
import { entraSettings } from './entra.mjs';

const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const KEYVAULT_COLLECTOR = 'keyvault';
const API = '7.4';
const VAULT_NAME = /^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$/;

export function keyVaultNames(env = process.env) {
  return [...new Set(String(env.C360_KEYVAULTS || '').split(/[,;]+/).map(s => s.trim().toLowerCase()).filter(s => VAULT_NAME.test(s)))];
}

const isoFromUnix = s => (Number.isFinite(s) ? new Date(s * 1000).toISOString() : null);
const lastSegment = id => { try { return decodeURIComponent(new URL(id).pathname.split('/').filter(Boolean)[1] || ''); } catch { return ''; } };
const b64urlHex = s => { try { const h = Buffer.from(String(s), 'base64url').toString('hex').toUpperCase(); return h.length === 40 ? h : null; } catch { return null; } };

// Lists one collection of one vault, following nextLink only inside that vault. Returns the raw items.
async function listAll(fetchImpl, vault, collection, token) {
  const base = `https://${vault}.vault.azure.net/`;
  let url = `${base}${collection}?api-version=${API}&maxresults=25`;
  const items = [];
  for (let page = 0; url && page < 200; page++) {
    let res;
    try { res = await fetchImpl(url, { headers: { Authorization: `Bearer ${token}` } }); }
    catch (e) {
      const code = e?.cause?.code || e?.code || '';
      // A vault that does not exist (not created yet, deleted, or misspelt) has no DNS name: one clear line, not "fetch failed".
      const err = new Error(code === 'ENOTFOUND' || code === 'EAI_AGAIN'
        ? `Key Vault ${vault}: ${vault}.vault.azure.net does not resolve: the vault does not exist yet (or the name in C360_KEYVAULTS is wrong)`
        : `Key Vault ${vault} ${collection}: network error ${code || String(e?.message || e)}`.trim());
      err.status = code === 'ENOTFOUND' ? 404 : 0;
      throw err;
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      const said = String(body?.error?.message || '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200);
      const hint = res.status === 403 ? ' (the collector app has no list access to this vault: give it the role Key Vault Reader on the vault, or a List-only access policy)'
        : res.status === 401 ? ' (token refused)' : '';
      const err = new Error(`Key Vault ${vault} ${collection}: HTTP ${res.status}${said ? `: ${said}` : ''}${hint}`);
      err.status = res.status;
      throw err;
    }
    items.push(...(Array.isArray(body.value) ? body.value : []));
    url = typeof body.nextLink === 'string' && body.nextLink.startsWith(base) ? body.nextLink : null;
  }
  return items;
}

async function vaultToken(fetchImpl, s) {
  const res = await fetchImpl(`https://login.microsoftonline.com/${encodeURIComponent(s.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: s.clientId, client_secret: s.clientSecret, scope: 'https://vault.azure.net/.default', grant_type: 'client_credentials' }) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`sign-in for Key Vault failed: HTTP ${res.status} ${String(body.error || '')} ${String(body.error_description || '').split('\n')[0].slice(0, 200)}`.trim());
  return body.access_token;
}

// Runs one scan of every configured vault and returns a c360 envelope (secrets[] holds names and dates only).
export async function collectKeyVaults({ env = process.env, now = () => new Date(), fetchImpl = fetch, host = env.C360_HOST || 'c360-host' } = {}) {
  const vaults = keyVaultNames(env);
  const envelope = { schema: ENVELOPE_SCHEMA, collector: KEYVAULT_COLLECTOR, host, collectedAt: now().toISOString(),
    certificates: [], keys: [], secrets: [], errors: [] };
  if (!vaults.length) return envelope;
  const s = entraSettings(env);
  if (s.mode !== 'secret') { envelope.errors.push(`Key Vault needs the collector app's sign-in (F360_TENANT_ID, F360_CLIENT_ID, client secret): ${s.problems.join('; ') || 'not set'}`); return envelope; }
  const scrub = m => String(m).split(s.clientSecret).join('***');
  let token;
  try { token = await vaultToken(fetchImpl, s); } catch (err) { envelope.errors.push(scrub(err.message)); return envelope; }
  for (const vault of vaults) {
    const store = `Key Vault ${vault}`, common = { store, storeType: 'azure-keyvault', tenant: s.tenantId, vault };
    for (const collection of ['secrets', 'keys', 'certificates']) {
      let items;
      try { items = await listAll(fetchImpl, vault, collection, token); }
      catch (err) { envelope.errors.push(scrub(err.message)); if (err.status === 403 || err.status === 404) break; continue; }
      for (const it of items) {
        if (it.managed === true) continue;   // the secret/key that backs a Key Vault certificate: listed once, as the certificate
        const id = it.id || it.kid, name = lastSegment(id), a = it.attributes || {};
        if (!name) continue;
        envelope.secrets.push({ ...common, kind: collection === 'secrets' ? 'keyvault-secret' : collection === 'keys' ? 'keyvault-key' : 'keyvault-certificate',
          name, location: `https://${vault}.vault.azure.net/${collection}/${name}`,
          valueType: collection === 'secrets' ? (it.contentType || null) : collection === 'certificates' ? (b64urlHex(it.x5t) ? `SHA-1 ${b64urlHex(it.x5t)}` : null) : null,
          createdAt: isoFromUnix(a.created), updatedAt: isoFromUnix(a.updated), expiresAt: isoFromUnix(a.exp),
          enabled: typeof a.enabled === 'boolean' ? a.enabled : null });
      }
    }
  }
  return envelope;
}
