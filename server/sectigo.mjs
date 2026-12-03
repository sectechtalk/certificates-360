// Sectigo Certificate Manager (SCM) collector: the SSL/TLS certificates in your SCM account, read from the SCM REST API.
// Read-only: GET requests only (plus the OAuth token request). It never enrolls, renews, replaces or revokes anything.
//
// Built from Sectigo's published API documentation; NOT yet tested against a live SCM account.
// Endpoints and where they are documented (scm.devx.sectigo.com):
//   POST https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token   reference/createaccesstoken
//        (client_credentials; Authorization: Bearer <access_token>)                           docs/authentication
//   GET  {base}/api/ssl/v3?filter=status%3D<Issued|Revoked|Expired>&page=…&size=200            reference/get-ssl-certificates-list
//        (filter syntax: docs/filtering-and-sorting; size max 200; no total count, page until a short page)
//   GET  {base}/api/ssl/v2/collect/{sslId}?format=x509CO   (certificate only, PEM)           reference/collect-ssl-certificate
//   Base URL: https://admin.{instance}.sectigo.com (OAuth, preferred) or https://cert-manager.com (header login)
//                                                                                           docs/base-url-explanation
//   Header login: headers login, password, customerUri                                     docs/authentication
//   Rate limit: per SCM instance and IP, per minute; HTTP 429 {code:-53, description}       docs/rate-limiting
//
// Settings (environment). One of two sign-ins:
//   OAuth (preferred):  C360_SECTIGO_INSTANCE (e.g. enterprise, hard, eu; given at onboarding) + C360_SECTIGO_CLIENT_ID
//   Header login:       C360_SECTIGO_LOGIN + C360_SECTIGO_CUSTOMER_URI (base https://cert-manager.com)
//   C360_SECTIGO_SECRET_FILE   the client secret (OAuth) or the API account's password (header login), Docker secret
//                              sectigo_secret. Empty = collector off. Use an SCM API admin limited to viewing certificates.
//   C360_SECTIGO_MAX           most certificates to download per run (default 2000)
import { ENVELOPE_SCHEMA, readSecret, firstPemAsDer, clean, scrubber, paced, json, sleep } from './vendorca.mjs';

export const SECTIGO_COLLECTOR = 'sectigo';
export const SECTIGO_TOKEN_URL = 'https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token';
export const SECTIGO_STATUSES = ['Issued', 'Revoked', 'Expired'];   // status enum (reference/get-ssl-certificates-list-v2)
const PAGE = 200;
const INSTANCE = /^[a-z0-9-]{1,40}$/;

export function sectigoSettings(env = process.env) {
  const problems = [];
  const secret = readSecret(env, 'C360_SECTIGO_SECRET', problems);
  const instance = String(env.C360_SECTIGO_INSTANCE || '').trim().toLowerCase();
  const clientId = String(env.C360_SECTIGO_CLIENT_ID || '').trim();
  const login = String(env.C360_SECTIGO_LOGIN || '').trim();
  const customerUri = String(env.C360_SECTIGO_CUSTOMER_URI || '').trim();
  const max = Math.max(1, Math.min(20000, Number(env.C360_SECTIGO_MAX) || 2000));
  if (!secret) return { mode: problems.length ? 'incomplete' : 'off', problems };
  if (clientId || instance) {
    if (!clientId) problems.push('C360_SECTIGO_CLIENT_ID is not set');
    if (!INSTANCE.test(instance)) problems.push('C360_SECTIGO_INSTANCE must be your SCM instance name (for example enterprise)');
    if (problems.length) return { mode: 'incomplete', problems };
    return { mode: 'oauth', base: `https://admin.${instance}.sectigo.com`, clientId, secret, max, problems };
  }
  if (!login) problems.push('set C360_SECTIGO_INSTANCE + C360_SECTIGO_CLIENT_ID (OAuth) or C360_SECTIGO_LOGIN + C360_SECTIGO_CUSTOMER_URI (header login)');
  else if (!customerUri) problems.push('C360_SECTIGO_CUSTOMER_URI is not set');
  if (problems.length) return { mode: 'incomplete', problems };
  return { mode: 'header', base: 'https://cert-manager.com', login, customerUri, secret, max, problems };
}

const errorText = (status, body) => {
  const b = json(body);
  const said = b && (b.description || b.code !== undefined) ? `${clean(b.code, 20) ?? ''} ${clean(b.description, 200) || ''}`.trim() : '';
  const hint = status === 401 ? ' (sign-in refused: check sectigo-secret in the vault and the login settings)' : status === 403 ? ' (the API account cannot view SSL certificates)' : status === 429 ? ' (rate limit; the next run continues)' : '';
  return `HTTP ${status}${said ? `: ${said}` : ''}${hint}`;
};

async function sectigoToken(fetchImpl, s) {
  const res = await fetchImpl(SECTIGO_TOKEN_URL, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams({ client_id: s.clientId, client_secret: s.secret, grant_type: 'client_credentials' }) });
  const body = json(await res.text().catch(() => '')) || {};
  if (!res.ok || !body.access_token) throw new Error(`sign-in failed: HTTP ${res.status} ${clean(body.error, 60) || ''} ${clean(body.error_description, 200) || ''}`.trim());
  return body.access_token;
}

// The SCM id of a list item. The list response schema is not published; sslId is the documented sort/filter key.
const idOf = it => [it?.sslId, it?.id].map(Number).find(n => Number.isInteger(n) && n > 0) ?? null;

// Runs one read of the account and returns a c360 envelope. fetchImpl and wait are injectable for tests.
export async function collectSectigo({ env = process.env, now = () => new Date(), fetchImpl = fetch, wait = sleep,
  host = env.C360_HOST || 'c360-host', delayMs = 250, retryAfterMs = 61_000 } = {}) {
  const s = sectigoSettings(env);
  const envelope = { schema: ENVELOPE_SCHEMA, collector: SECTIGO_COLLECTOR, host, collectedAt: now().toISOString(),
    certificates: [], keys: [], errors: [...s.problems], vendor: { name: 'Sectigo Certificate Manager', liveTested: false, listed: 0, skipped: 0 } };
  if (s.mode !== 'oauth' && s.mode !== 'header') return envelope;
  const scrub = scrubber(s.secret);
  try {
    const headers = { Accept: 'application/json' };
    if (s.mode === 'oauth') headers.Authorization = `Bearer ${await sectigoToken(fetchImpl, s)}`;
    else Object.assign(headers, { login: s.login, password: s.secret, customerUri: s.customerUri });
    const get = (url, accept) => paced(fetchImpl, url, { headers: accept ? { ...headers, Accept: accept } : headers }, { delayMs, retryAfterMs, wait });
    const items = [];
    for (const status of SECTIGO_STATUSES) {
      for (let page = 0; page < 100; page++) {
        const { res, text } = await get(`${s.base}/api/ssl/v3?filter=${encodeURIComponent(`status=${status}`)}&page=${page}&size=${PAGE}&sort=sslId,asc`);
        if (!res.ok) throw new Error(`list SSL certificates (${status}): ${errorText(res.status, text)}`);
        const body = json(text);
        const list = Array.isArray(body) ? body : Array.isArray(body?.content) ? body.content : [];
        items.push(...list.map(it => ({ it, status })));
        if (list.length < PAGE) break;
      }
    }
    envelope.vendor.listed = items.length;
    const seen = new Set();
    let failures = 0;
    for (const { it, status } of items) {
      const id = idOf(it);
      if (!id || seen.has(id)) { envelope.vendor.skipped++; continue; }
      seen.add(id);
      if (envelope.certificates.length >= s.max) { envelope.errors.push(`stopped at C360_SECTIGO_MAX (${s.max}) certificates; the rest were not read`); break; }
      const { res, text } = await get(`${s.base}/api/ssl/v2/collect/${id}?format=x509CO`, 'application/octet-stream');
      const der = res.ok ? firstPemAsDer(text) : null;
      const location = `Sectigo SCM certificate ${id}`;
      if (der) { envelope.certificates.push({ der, location, status: status === 'Revoked' ? 'Revoked' : null, target: clean(it.certType?.name ?? it.sslType?.name, 120) }); continue; }
      envelope.errors.push(`certificate ${id}: download ${res.ok ? 'had no PEM certificate' : errorText(res.status, text)}`);
      if (++failures > 25) { envelope.errors.push('too many failures; stopped'); break; }
    }
  } catch (err) {
    envelope.errors.push(`Sectigo: ${scrub(err?.message || err).slice(0, 500)}`);
  }
  envelope.errors = envelope.errors.map(scrub);
  return envelope;
}
