import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import os from 'node:os';
import { createApp } from '../server/index.mjs';
import { authConfig, createAuth, verifyIdToken, createKeyStore, safeReturn, isPrivateAddress, isPublicPath, parseCookies, COOKIE } from '../server/auth.mjs';

// Fictional tenant, app and group (never real IDs: the public export gate refuses GUIDs it does not know).
const TENANT = '11111111-2222-3333-4444-555555555555';
const CLIENT = '0f1e2d3c-aaaa-bbbb-cccc-1234567890ab';
const GROUP = '6c0e7a1b-1111-2222-3333-444455556666';
const ENV = { C360_AUTH_TENANT_ID: TENANT, C360_AUTH_CLIENT_ID: CLIENT, C360_AUTH_GROUP_ID: GROUP };

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
const fakeFetch = async url => {
  assert.equal(url, `https://login.microsoftonline.com/${TENANT}/discovery/v2.0/keys`);
  return { ok: true, status: 200, json: async () => ({ keys: [jwk] }) };
};
const b64u = o => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(claims, { key = privateKey, kid = 'k1' } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const body = { iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, tid: TENANT, aud: CLIENT, exp: now + 3600, nbf: now - 10, iat: now - 10,
    oid: 'user-1', name: 'Alex Admin', preferred_username: 'alex@contoso.example', amr: ['pwd', 'mfa'], groups: [GROUP], ...claims };
  const head = b64u({ alg: 'RS256', typ: 'JWT', kid });
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${head}.${b64u(body)}`), key).toString('base64url');
  return `${head}.${b64u(body)}.${sig}`;
}
const check = (token, extra = {}) => verifyIdToken(token, { tenantId: TENANT, clientId: CLIENT, groupId: GROUP, nonce: 'n1', keyStore: createKeyStore({ tenantId: TENANT, fetchImpl: fakeFetch }), ...extra });

test('settings: entra is the default and refuses to run half set up; demo needs the demo data', () => {
  assert.equal(authConfig({}).mode, 'entra');
  assert.equal(authConfig({}).problems.length, 3);
  assert.deepEqual(authConfig(ENV).problems, []);
  assert.match(authConfig({ ...ENV, C360_PUBLIC_URL: 'http://192.0.2.31:3360' }).problems[0], /https/);
  assert.deepEqual(authConfig({ ...ENV, C360_PUBLIC_URL: 'https://c360.contoso.example:3360/' }).problems, []);
  assert.equal(authConfig({ ...ENV, C360_PUBLIC_URL: 'https://c360.contoso.example:3360/' }).publicUrl, 'https://c360.contoso.example:3360');
  assert.match(authConfig({ C360_AUTH: 'demo' }).problems[0], /C360_DEMO=1/);
  assert.deepEqual(authConfig({ C360_AUTH: 'demo', C360_DEMO: '1' }).problems, []);
  assert.deepEqual(authConfig({ C360_AUTH: 'none' }).problems, []);
  assert.match(authConfig({ C360_AUTH: 'off' }).problems[0], /not a mode/);
});

test('ID token: signature, tenant, app, nonce, MFA and group are all enforced', async () => {
  const ok = await check(idToken({ nonce: 'n1' }));
  assert.equal(ok.upn, 'alex@contoso.example');
  await assert.rejects(check(idToken({ nonce: 'n1', amr: ['pwd'] })), /multifactor/);
  await assert.rejects(check(idToken({ nonce: 'n1', amr: undefined })), /no amr claim/);
  await assert.rejects(check(idToken({ nonce: 'n1', groups: ['someone-else'] })), /not in the group/);
  await assert.rejects(check(idToken({ nonce: 'n1', groups: undefined, _claim_names: { groups: 'src1' } })), /too many groups/);
  await assert.rejects(check(idToken({ nonce: 'other' })), /does not match/);
  await assert.rejects(check(idToken({ nonce: 'n1', aud: '00000000-0000-0000-0000-000000000000' })), /different app/);
  await assert.rejects(check(idToken({ nonce: 'n1', tid: '00000000-0000-0000-0000-000000000000' })), /this tenant/);
  await assert.rejects(check(idToken({ nonce: 'n1', iss: 'https://login.microsoftonline.com/common/v2.0' })), /different tenant/);
  await assert.rejects(check(idToken({ nonce: 'n1', exp: Math.floor(Date.now() / 1000) - 3600 })), /expired/);
  const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  await assert.rejects(check(idToken({ nonce: 'n1' }, { key: other })), /signature/);
  await assert.rejects(check(idToken({ nonce: 'n1' }, { kid: 'unknown' })), /does not publish/);
  const [h, b] = idToken({ nonce: 'n1' }).split('.');
  await assert.rejects(check(`${h}.${b}.`), /signature/);
  const none = `${b64u({ alg: 'none', kid: 'k1' })}.${b}.`;
  await assert.rejects(check(none), /RS256/);
});

test('helpers: return paths stay inside c360, private addresses, public paths', () => {
  assert.equal(safeReturn('/#expiry'), '/#expiry');
  for (const bad of ['https://evil.example/', '//evil.example', '/\\evil.example', 'javascript:alert(1)', '/x\r\nSet-Cookie: a']) assert.equal(safeReturn(bad), '/', bad);
  for (const a of ['127.0.0.1', '::1', '::ffff:192.168.50.5', '10.1.2.3', '172.20.1.1', 'fd00::1']) assert.ok(isPrivateAddress(a), a);
  for (const a of ['8.8.8.8', '172.32.0.1', '::ffff:20.1.1.1', '2001:db8::1']) assert.ok(!isPrivateAddress(a), a);
  assert.ok(isPublicPath('POST', '/api/renewals/abc/csr'));
  assert.ok(!isPublicPath('POST', '/api/renewals/abc/cancel'));
  assert.ok(!isPublicPath('GET', '/api/inventory'));
  assert.deepEqual(parseCookies('a=1; c360_session=x.y'), { a: '1', c360_session: 'x.y' });
});

const HOST_KEY = 'a'.repeat(64);
function start(env) {
  const logs = [];
  const auth = createAuth({ config: authConfig(env), fetchImpl: fakeFetch, log: l => logs.push(l), hostKey: () => HOST_KEY });
  const server = createApp({ inboxDir: os.tmpdir(), auth, renewalConfig: () => ({}) }).listen(0);
  return { server, base: `http://localhost:${server.address().port}`, logs };
}

test('entra mode: nothing without sign-in; a full MFA sign-in opens the dashboard; answers are single use', async () => {
  const { server, base } = start(ENV);
  try {
    const root = await fetch(`${base}/`, { redirect: 'manual' });
    assert.equal(root.status, 302);
    assert.match(root.headers.get('location'), /^\/auth\/login\?return=%2F$/);
    assert.equal((await fetch(`${base}/api/inventory`)).status, 401);
    assert.equal((await fetch(`${base}/app.js`, { redirect: 'manual' })).status, 302);
    assert.deepEqual(await (await fetch(`${base}/api/health`)).json(), { ok: true });   // probes learn nothing
    // Machine endpoints keep their own credentials: they reach the route (403 = wrong token, from the route).
    const csr = await fetch(`${base}/api/renewals/0123456789abcdef/csr`, { method: 'POST', headers: { 'content-type': 'application/json', 'X-C360-Token': 'f'.repeat(64) }, body: '{}' });
    assert.equal(csr.status, 403);
    assert.match((await csr.json()).error, /token/);

    // The c360 tools on the Docker host: the host key opens the API (not pages); a wrong key does not.
    assert.equal((await fetch(`${base}/api/inventory`, { headers: { 'X-C360-Host-Key': HOST_KEY } })).status, 200);
    assert.equal((await fetch(`${base}/api/inventory`, { headers: { 'X-C360-Host-Key': 'b'.repeat(64) } })).status, 401);
    assert.equal((await fetch(`${base}/`, { redirect: 'manual', headers: { 'X-C360-Host-Key': HOST_KEY } })).status, 302);

    const login = await fetch(`${base}/auth/login?return=${encodeURIComponent('/#secrets')}`, { redirect: 'manual' });
    assert.equal(login.status, 302);
    const to = new URL(login.headers.get('location'));
    assert.equal(to.origin + to.pathname, `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`);
    assert.equal(to.searchParams.get('client_id'), CLIENT);
    assert.equal(to.searchParams.get('response_mode'), 'form_post');
    assert.equal(to.searchParams.get('redirect_uri'), `${base}/auth/callback`);
    const state = to.searchParams.get('state'), nonce = to.searchParams.get('nonce');

    // Entra's form post comes from another site, with no custom header: the request guard lets this one path through.
    const post = body => fetch(`${base}/auth/callback`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://login.microsoftonline.com' }, body: new URLSearchParams(body) });
    const noMfa = await post({ id_token: idToken({ nonce, amr: ['pwd'] }), state });
    assert.equal(noMfa.status, 403);
    assert.match(await noMfa.text(), /multifactor/);
    const good = await post({ id_token: idToken({ nonce }), state });
    assert.equal(good.status, 303);
    assert.equal(good.headers.get('location'), '/#secrets');
    const cookie = good.headers.get('set-cookie');
    assert.match(cookie, new RegExp(`^${COOKIE}=`));
    assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Lax/);
    const replay = await post({ id_token: idToken({ nonce }), state });
    assert.equal(replay.status, 403);
    assert.match(await replay.text(), /already used/);

    const jar = { cookie: cookie.split(';')[0] };
    assert.equal((await fetch(`${base}/api/inventory`, { headers: jar })).status, 200);
    assert.equal((await fetch(`${base}/`, { headers: jar })).status, 200);
    assert.equal((await (await fetch(`${base}/api/health`, { headers: jar })).json()).inbox, os.tmpdir());
    const me = await (await fetch(`${base}/auth/me`, { headers: jar })).json();
    assert.deepEqual(me.user, { name: 'Alex Admin', upn: 'alex@contoso.example' });
    // A tampered cookie is refused. (Change a character of the signed body, not the MAC's last character: in base64url
    // its low bits are padding, so flipping them can decode to the same bytes and make the test flaky.)
    const tampered = jar.cookie.replace(`${COOKIE}=e`, `${COOKIE}=f`);
    assert.notEqual(tampered, jar.cookie);
    assert.equal((await fetch(`${base}/api/inventory`, { headers: { cookie: tampered } })).status, 401);
    // Sign out clears the cookie and goes to Entra's sign-out, which returns to the signed-out page.
    const out = await fetch(`${base}/auth/logout`, { redirect: 'manual', headers: jar });
    assert.match(out.headers.get('set-cookie'), /Max-Age=0/);
    assert.match(out.headers.get('location'), /oauth2\/v2\.0\/logout\?post_logout_redirect_uri=/);
    assert.match(await (await fetch(`${base}/auth/callback`)).text(), /Signed out/);
    // A forged state is refused.
    const forged = await post({ id_token: idToken({ nonce: 'x' }), state: 'eyJuIjoieCJ9.AAAA' });
    assert.equal(forged.status, 403);
  } finally { server.close(); }
});

test('with C360_PUBLIC_URL (https on the LAN), Entra returns to that address', async () => {
  const s2 = start({ ...ENV, C360_PUBLIC_URL: 'https://192.0.2.31:3443' });
  try {
    const login = await fetch(`${s2.base}/auth/login`, { redirect: 'manual' });
    assert.equal(new URL(login.headers.get('location')).searchParams.get('redirect_uri'), 'https://192.0.2.31:3443/auth/callback');
    // A browser on the plain-http address is sent to the https address (where the Secure cookie lives).
    const page = await fetch(`${s2.base}/#expiry`, { redirect: 'manual' });
    assert.equal(page.status, 302);
    assert.equal(page.headers.get('location'), 'https://192.0.2.31:3443/');
  } finally { s2.server.close(); }
});

test('not set up: every page and API is refused (fail closed); demo and none modes say there is no sign-in', async () => {
  const a = start({});
  try {
    const page = await fetch(`${a.base}/`);
    assert.equal(page.status, 503);
    assert.match(await page.text(), /Register-C360SignIn\.ps1/);
    assert.equal((await fetch(`${a.base}/api/inventory`)).status, 503);
    assert.deepEqual(await (await fetch(`${a.base}/api/health`)).json(), { ok: true });
    assert.ok(a.logs.some(l => /NOT SET UP/.test(l)));
  } finally { a.server.close(); }
  const d = start({ C360_AUTH: 'demo', C360_DEMO: '1' });
  try {
    assert.equal((await fetch(`${d.base}/api/inventory`)).status, 200);
    assert.match((await (await fetch(`${d.base}/auth/me`)).json()).banner, /Demo mode/);
  } finally { d.server.close(); }
  const n = start({ C360_AUTH: 'none' });
  try {
    assert.equal((await fetch(`${n.base}/api/inventory`)).status, 200);
    assert.match((await (await fetch(`${n.base}/auth/me`)).json()).banner, /No sign-in/);
  } finally { n.server.close(); }
});
