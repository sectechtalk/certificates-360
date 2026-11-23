// Sign-in for c360: Microsoft Entra ID (OpenID Connect) with multifactor authentication, ON by default and fail closed.
//
// How it works (no client secret, no extra packages):
// - /auth/login sends the browser to Entra with response_type=id_token and response_mode=form_post. Entra posts a
//   signed ID token back to /auth/callback. c360 checks its signature (the tenant's published keys), issuer, tenant,
//   audience, lifetime and nonce, then three things c360 insists on:
//     1. MFA: the token's amr claim must contain "mfa" (Entra adds it only after a second factor). The Conditional
//        Access policy made by tools/Register-C360SignIn.ps1 forces the second factor; this check makes c360 refuse a
//        token without one even if that policy is switched off or missing.
//     2. Group: the token's groups claim must contain C360_AUTH_GROUP_ID (the group allowed to use c360).
//     3. Tenant: only C360_AUTH_TENANT_ID. Guests and other tenants are refused.
// - A signed, HttpOnly session cookie (8 hours by default) then lets the browser in.
//
// Modes (C360_AUTH):
//   entra (default, also when unset) - sign-in required. Missing tenant, client or group ID = every page answers
//                                      "sign-in is not set up" (503). Nothing is shown without sign-in.
//   demo                             - only together with C360_DEMO=1 (compose.demo.yaml, fictional data). No sign-in,
//                                      a banner on every page says so. Refused for real data.
//   none                             - no sign-in, for a lab PC on a trusted LAN only. Answers loopback and private
//                                      (RFC 1918 / ULA) client addresses only, and shows a banner on every page.
// Machine callers keep their own credentials and never use the browser session: renewal agents (X-C360-Agent-Key),
// one-time renewal tokens (X-C360-Token), and the c360 tools on the Docker host (Submit-C360Renewal.ps1,
// Invoke-C360Defender.ps1, the update check), which send X-C360-Host-Key: a random key c360 writes to
// data/csr/host-tools.key on first start, readable only on the Docker host. /api/health answers { ok } only.
//
// https: Microsoft returns sign-ins only to https:// (or http://localhost). With a certificate, c360 serves https on
// C360_HTTPS_PORT (3443) next to plain http on 3360, which agents and host tools keep using. A browser that opens the
// http address is sent to C360_PUBLIC_URL; the session cookie is Secure, so it never travels over http.
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

export const COOKIE = 'c360_session';
const LOGIN_HOST = 'https://login.microsoftonline.com';
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SKEW = 300;                      // seconds of clock skew allowed on exp/nbf
const STATE_SECONDS = 600;             // a sign-in must finish within 10 minutes

// Paths that never need the browser session: sign-in itself, the health probe, the CSP report collector and the
// machine endpoints that check their own credentials (renewal agents and one-time renewal tokens).
const PUBLIC = [/^\/auth\//, /^\/api\/health$/, /^\/csp-report$/, /^\/favicon\.ico$/];
const MACHINE = [
  { method: 'POST', re: /^\/api\/agents\/register$/ },
  { method: 'GET', re: /^\/api\/agent\/(status|renewals)$/ },
  { method: 'GET', re: /^\/api\/renewals\/[^/]+\/(request|certificate|chain)$/ },
  { method: 'POST', re: /^\/api\/renewals\/[^/]+\/(csr|installed)$/ },
];
export function isPublicPath(method, path) {
  if (PUBLIC.some(re => re.test(path))) return true;
  return MACHINE.some(m => m.method === method && m.re.test(path));
}

function readSecretFile(file) { try { return readFileSync(file, 'utf8').trim(); } catch { return ''; } }

// Reads the sign-in settings from the environment. Never throws: a bad setting becomes `problems`, and a mode with
// problems refuses every page (fail closed).
export function authConfig(env = process.env) {
  const raw = String(env.C360_AUTH ?? '').trim().toLowerCase();
  const mode = raw === '' ? 'entra' : raw;
  const problems = [];
  const cfg = {
    mode,
    tenantId: String(env.C360_AUTH_TENANT_ID || '').trim().toLowerCase(),
    clientId: String(env.C360_AUTH_CLIENT_ID || '').trim().toLowerCase(),
    groupId: String(env.C360_AUTH_GROUP_ID || '').trim().toLowerCase(),
    publicUrl: String(env.C360_PUBLIC_URL || '').trim().replace(/\/+$/, ''),
    readOnly: env.C360_READONLY === '1',
    sessionHours: Math.min(Math.max(Number(env.C360_SESSION_HOURS) || 8, 1), 24),
    sessionSecret: String(env.C360_SESSION_SECRET || '') || (env.C360_SESSION_SECRET_FILE ? readSecretFile(env.C360_SESSION_SECRET_FILE) : ''),
    problems,
  };
  if (!['entra', 'demo', 'none'].includes(mode)) problems.push(`C360_AUTH=${raw} is not a mode c360 knows (entra, demo or none).`);
  if (mode === 'demo' && env.C360_DEMO !== '1') problems.push('C360_AUTH=demo works only with the fictional demo data (C360_DEMO=1, compose.demo.yaml).');
  if (mode === 'entra') {
    if (!GUID.test(cfg.tenantId)) problems.push('C360_AUTH_TENANT_ID is missing or not a GUID (the Directory (tenant) ID).');
    if (!GUID.test(cfg.clientId)) problems.push('C360_AUTH_CLIENT_ID is missing or not a GUID (the Application (client) ID of the sign-in app).');
    if (!GUID.test(cfg.groupId)) problems.push('C360_AUTH_GROUP_ID is missing or not a GUID (the Object ID of the group allowed to use c360).');
    if (cfg.publicUrl) {
      try {
        const u = new URL(cfg.publicUrl);
        if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) problems.push('C360_PUBLIC_URL must start with https:// (Microsoft accepts http only for localhost).');
      } catch { problems.push('C360_PUBLIC_URL is not a URL.'); }
    }
  }
  return cfg;
}

// ---- small helpers ----
const b64u = buf => Buffer.from(buf).toString('base64url');
const fromB64u = s => Buffer.from(String(s), 'base64url');
function sign(secret, payload) {
  const body = b64u(JSON.stringify(payload));
  return `${body}.${b64u(crypto.createHmac('sha256', secret).update(body).digest())}`;
}
function unsign(secret, token) {
  const [body, mac] = String(token || '').split('.');
  if (!body || !mac) return null;
  const want = crypto.createHmac('sha256', secret).update(body).digest();
  const got = fromB64u(mac);
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  try { return JSON.parse(fromB64u(body).toString('utf8')); } catch { return null; }
}
export function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
const escHtml = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
function page(res, status, title, body) {
  res.status(status).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escHtml(title)} - Certificates 360</title></head><body><main><h1>${escHtml(title)}</h1>${body}</main></body></html>`);
}
// A return path inside c360 only (no scheme, no //host): stops the sign-in being used as an open redirect.
export function safeReturn(p) {
  const s = String(p || '/');
  return s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/\\') && !/[\r\n]/.test(s) ? s.slice(0, 512) : '/';
}
// Loopback and private client addresses (none mode).
export function isPrivateAddress(addr) {
  const a = String(addr || '').toLowerCase().replace(/^::ffff:/, '');
  if (a === '::1' || a.startsWith('127.')) return true;
  const m = a.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (m) {
    const [x, y] = [Number(m[1]), Number(m[2])];
    return x === 10 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254);
  }
  return /^f[cd][0-9a-f]{2}:/.test(a) || a.startsWith('fe80:');
}

// ---- ID token check ----
// Downloads and caches the tenant's signing keys (JWKS). An unknown key id triggers one refresh (keys roll over),
// at most every 5 minutes.
export function createKeyStore({ tenantId, fetchImpl = (...a) => fetch(...a), now = () => Date.now() }) {
  let keys = new Map(), fetchedAt = 0;
  async function refresh() {
    const r = await fetchImpl(`${LOGIN_HOST}/${tenantId}/discovery/v2.0/keys`);
    if (!r.ok) throw new Error(`could not download the tenant's signing keys (HTTP ${r.status})`);
    const body = await r.json();
    keys = new Map((body.keys || []).filter(k => k.kty === 'RSA' && k.kid).map(k => [k.kid, crypto.createPublicKey({ key: { kty: k.kty, n: k.n, e: k.e }, format: 'jwk' })]));
    fetchedAt = now();
  }
  return {
    async get(kid) {
      if (!keys.has(kid) && (now() - fetchedAt > 300_000 || !fetchedAt)) await refresh();
      else if (now() - fetchedAt > 86_400_000) await refresh();
      return keys.get(kid) || null;
    },
  };
}

// Returns the checked claims, or throws an Error whose message is safe to show the person signing in.
export async function verifyIdToken(token, { tenantId, clientId, groupId, nonce, keyStore, now = () => Date.now() }) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('Microsoft did not send an ID token.');
  let header, claims;
  try { header = JSON.parse(fromB64u(parts[0]).toString('utf8')); claims = JSON.parse(fromB64u(parts[1]).toString('utf8')); }
  catch { throw new Error('The ID token could not be read.'); }
  if (header.alg !== 'RS256' || !header.kid) throw new Error('The ID token is not signed the way Microsoft signs tokens (RS256).');
  const key = await keyStore.get(header.kid);
  if (!key) throw new Error('The ID token is signed with a key this tenant does not publish.');
  if (!crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), key, fromB64u(parts[2]))) throw new Error('The ID token signature is not valid.');
  const t = Math.floor(now() / 1000);
  if (claims.iss !== `${LOGIN_HOST}/${tenantId}/v2.0`) throw new Error('The ID token comes from a different tenant or endpoint than C360_AUTH_TENANT_ID.');
  if (String(claims.tid || '').toLowerCase() !== tenantId) throw new Error('Only accounts from this tenant can sign in.');
  if (String(claims.aud || '').toLowerCase() !== clientId) throw new Error('The ID token was issued to a different app than C360_AUTH_CLIENT_ID.');
  if (!(Number(claims.exp) > t - SKEW)) throw new Error('The ID token has expired. Sign in again.');
  if (claims.nbf && Number(claims.nbf) > t + SKEW) throw new Error('The ID token is not valid yet (check the clock on this computer).');
  if (!nonce || claims.nonce !== nonce) throw new Error('The sign-in answer does not match the sign-in request. Sign in again.');
  const amr = Array.isArray(claims.amr) ? claims.amr.map(String) : null;
  if (!amr) throw new Error('The ID token has no amr claim, so c360 cannot see whether MFA was used. Run tools/Register-C360SignIn.ps1 -Apply (it adds the amr optional claim).');
  if (!amr.includes('mfa')) throw new Error('This sign-in did not use multifactor authentication. c360 requires MFA. Sign in again with your second factor (the Conditional Access policy from tools/Register-C360SignIn.ps1 asks for it).');
  if (claims._claim_names?.groups) throw new Error('Your account is in too many groups for the token to list them. Run tools/Register-C360SignIn.ps1 -Apply, which limits the groups claim to groups assigned to the c360 app.');
  const groups = Array.isArray(claims.groups) ? claims.groups.map(g => String(g).toLowerCase()) : [];
  if (!groups.includes(groupId)) throw new Error('Your account is not in the group allowed to use c360 (C360_AUTH_GROUP_ID). Ask the c360 owner to add you.');
  return { oid: String(claims.oid || claims.sub || ''), name: String(claims.name || ''), upn: String(claims.preferred_username || ''), amr };
}

// ---- Express wiring ----
export function createAuth({ config = authConfig(), fetchImpl = (...a) => fetch(...a), now = () => Date.now(), port = 3360, log = line => console.log(line), hostKey = () => '' } = {}) {
  const cfg = config;
  const secret = cfg.sessionSecret || crypto.randomBytes(32).toString('hex');
  const usedNonces = new Map();          // nonce -> expiry (ms); a sign-in answer can be used once
  const keyStore = cfg.mode === 'entra' && !cfg.problems.length ? createKeyStore({ tenantId: cfg.tenantId, fetchImpl, now }) : null;
  const enabled = cfg.mode === 'entra';
  const usable = !cfg.problems.length;
  if (!usable) log(`c360 sign-in: NOT SET UP, every page is refused until it is. ${cfg.problems.join(' ')}`);
  else if (cfg.mode === 'demo') log('c360 sign-in: OFF (demo mode, fictional data only).');
  else if (cfg.mode === 'none') log('c360 sign-in: OFF (C360_AUTH=none). Only loopback and private network addresses are answered. Do not publish this port.');
  else {
    log(`c360 sign-in: Entra ID with MFA, tenant ${cfg.tenantId}, app ${cfg.clientId}, group ${cfg.groupId}.`);
    if (!cfg.sessionSecret) log('c360 sign-in: no C360_SESSION_SECRET set, so sessions end when the container restarts (people sign in again).');
  }

  // The address Entra returns to. C360_PUBLIC_URL, else the request's own address when that is localhost
  // (Microsoft accepts http only for localhost).
  function baseUrl(req) {
    if (cfg.publicUrl) return cfg.publicUrl;
    const host = String(req.headers.host || '');
    const name = host.replace(/:\d+$/, '').toLowerCase();
    if (name === 'localhost' || name === '127.0.0.1') return `${req.secure ? 'https' : 'http'}://localhost${host.match(/:\d+$/)?.[0] || `:${port}`}`;
    return null;
  }
  const isHttps = req => (baseUrl(req) || '').startsWith('https:');

  // The c360 tools on the Docker host (API only): X-C360-Host-Key must equal data/csr/host-tools.key.
  function hostTool(req) {
    const got = String(req.get?.('x-c360-host-key') || '');
    if (!got || !req.path.startsWith('/api/')) return null;
    const want = String(hostKey() || '');
    if (want.length < 32) return null;
    const a = Buffer.from(got), b = Buffer.from(want);
    return a.length === b.length && crypto.timingSafeEqual(a, b) ? { v: 1, name: 'c360 host tools', upn: '', tool: true } : null;
  }
  function session(req) {
    if (!enabled || !usable) return null;
    const s = unsign(secret, parseCookies(req.headers.cookie)[COOKIE]);
    if (!s || s.v !== 1 || !(s.exp > now())) return null;
    return s;
  }
  function setCookie(res, value, req, maxAgeSeconds) {
    const parts = [`${COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSeconds}`];
    if (isHttps(req)) parts.push('Secure');
    res.append('Set-Cookie', parts.join('; '));
  }
  function notSetUp(req, res) {
    const items = cfg.problems.map(p => `<li>${escHtml(p)}</li>`).join('');
    if (req.path.startsWith('/api/')) return res.status(503).json({ error: 'c360 sign-in is not set up', problems: cfg.problems });
    return page(res, 503, 'Sign-in is not set up', `<p>c360 shows nothing until sign-in is set up. Fix these settings in <code>.env</code> and restart c360:</p><ul>${items}</ul><p>To register the sign-in app in your own tenant, run <code>tools/Register-C360SignIn.ps1</code> (dry run), then with <code>-Apply</code>. See the README section "Sign-in".</p>`);
  }

  const router = (req, res, next) => {
    // Banner text for the dashboard (GET /auth/me) and the guard.
    if (req.path === '/auth/me') {
      const s = session(req);
      return res.json({
        mode: cfg.mode, signedIn: Boolean(s), user: s ? { name: s.name, upn: s.upn } : null, setUp: usable, readOnly: cfg.readOnly,
        banner: !usable ? 'Sign-in is not set up.' : cfg.mode === 'demo' && cfg.readOnly ? 'Public demo: fictional contoso.example data, read only. Nothing here is connected to a real network.' : cfg.mode === 'demo' ? 'Demo mode: no sign-in, fictional data only.' : cfg.mode === 'none' ? 'No sign-in (C360_AUTH=none): trusted LAN only. Set up Entra sign-in before anyone else can reach this port.' : null,
      });
    }
    if (!usable) {
      if (req.path === '/api/health') return res.json({ ok: true });
      if (isPublicPath(req.method, req.path) && !req.path.startsWith('/auth/')) return next();
      return notSetUp(req, res);
    }
    if (cfg.mode === 'none') {
      const addr = req.socket?.remoteAddress;
      if (!isPrivateAddress(addr)) return res.status(403).type('text').send('c360 has no sign-in in this mode (C360_AUTH=none) and answers private network addresses only.');
      return next();
    }
    if (cfg.mode === 'demo') return next();

    // ---- entra ----
    if (req.path === '/auth/login') {
      const base = baseUrl(req);
      if (!base) return page(res, 503, 'Set C360_PUBLIC_URL', `<p>Microsoft sends you back to c360 after sign-in, and it accepts only <code>https://</code> addresses (or <code>http://localhost</code>). You opened c360 at <code>${escHtml(req.headers.host || '')}</code>. Set <code>C360_PUBLIC_URL</code> in <code>.env</code> to the https address of this c360 (and add <code>&lt;that address&gt;/auth/callback</code> to the app's redirect URIs with tools/Register-C360SignIn.ps1), or open <a href="http://localhost:${port}/">http://localhost:${port}</a> on the c360 computer.</p>`);
      const nonce = b64u(crypto.randomBytes(18));
      const state = sign(secret, { n: nonce, r: safeReturn(req.query.return), e: now() + STATE_SECONDS * 1000 });
      const q = new URLSearchParams({ client_id: cfg.clientId, response_type: 'id_token', redirect_uri: `${base}/auth/callback`, response_mode: 'form_post', scope: 'openid profile', state, nonce });
      return res.redirect(302, `${LOGIN_HOST}/${cfg.tenantId}/oauth2/v2.0/authorize?${q}`);
    }
    if (req.path === '/auth/callback' && req.method === 'GET') {
      return page(res, 200, 'Signed out', '<p>You are signed out of Certificates 360.</p><p><a href="/auth/login">Sign in again</a></p>');
    }
    if (req.path === '/auth/callback' && req.method === 'POST') {
      return (async () => {
        const fail = msg => page(res, 403, 'Sign-in refused', `<p>${escHtml(msg)}</p><p><a href="/auth/login">Try again</a></p>`);
        const body = req.body || {};
        if (body.error) return fail(`Microsoft answered: ${String(body.error_description || body.error).split('\n')[0].slice(0, 300)}`);
        const st = unsign(secret, body.state);
        if (!st || !(st.e > now())) return fail('The sign-in took too long or did not start here. Sign in again.');
        if (usedNonces.has(st.n)) return fail('This sign-in answer was already used. Sign in again.');
        for (const [n, exp] of usedNonces) if (exp < now()) usedNonces.delete(n);
        let user;
        try { user = await verifyIdToken(body.id_token, { tenantId: cfg.tenantId, clientId: cfg.clientId, groupId: cfg.groupId, nonce: st.n, keyStore, now }); }
        catch (err) { log(`c360 sign-in refused: ${err.message}`); return fail(err.message); }
        usedNonces.set(st.n, st.e);
        const exp = now() + cfg.sessionHours * 3600_000;
        setCookie(res, sign(secret, { v: 1, oid: user.oid, name: user.name, upn: user.upn, exp }), req, cfg.sessionHours * 3600);
        log(`c360 sign-in: ${user.upn || user.oid} signed in (amr ${user.amr.join(',')}).`);
        return res.redirect(303, safeReturn(st.r));
      })().catch(next);
    }
    if (req.path === '/auth/logout') {
      setCookie(res, '', req, 0);
      const base = baseUrl(req);
      const q = base ? `?${new URLSearchParams({ post_logout_redirect_uri: `${base}/auth/callback` })}` : '';
      return res.redirect(302, `${LOGIN_HOST}/${cfg.tenantId}/oauth2/v2.0/logout${q}`);
    }
    if (isPublicPath(req.method, req.path)) {
      if (req.path === '/api/health') { req.c360User = session(req) || hostTool(req); }
      return next();
    }
    const tool = hostTool(req);
    if (tool) { req.c360User = tool; return next(); }
    // A browser on another address (the plain-http port, or a LAN IP when C360_PUBLIC_URL is a name) goes to the
    // public https address, where the Secure session cookie lives.
    if (cfg.publicUrl && (req.method === 'GET' || req.method === 'HEAD') && !req.path.startsWith('/api/')) {
      const want = new URL(cfg.publicUrl);
      const here = `${req.secure ? 'https:' : 'http:'}//${String(req.headers.host || '').toLowerCase()}`;
      if (here !== `${want.protocol}//${want.host}`) return res.redirect(302, `${cfg.publicUrl}${safeReturn(req.originalUrl)}`);
    }
    const s = session(req);
    if (s) { req.c360User = s; return next(); }
    if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Sign in to c360 first.', login: '/auth/login' });
    if (req.method === 'GET' || req.method === 'HEAD') return res.redirect(302, `/auth/login?${new URLSearchParams({ return: req.originalUrl || '/' })}`);
    return res.status(401).type('text').send('Sign in to c360 first.');
  };
  // Full health details only to a signed-in person or when sign-in is off (demo/none); a probe gets { ok }.
  const showDetails = req => usable && (cfg.mode !== 'entra' || Boolean(req.c360User));
  return { router, config: cfg, showDetails, isPublicPath };
}
