import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cleanSecret, rotateSteps, secretRows, summarizeSecrets } from '../server/secrets.mjs';
import { collectKeyVaults, keyVaultNames } from '../server/keyvault.mjs';
import { buildInventory, validateEnvelope } from '../server/model.mjs';
import { createScheduler } from '../server/scheduler.mjs';

const NOW = new Date('2026-11-16T00:00:00Z');
const env = (collector, secrets, extra = {}) => ({ schema: 'c360.envelope/1', collector, host: 'HOST01', collectedAt: '2026-11-15T00:00:00Z', certificates: [], keys: [], secrets, ...extra });
const vaultSecret = (name, over = {}) => ({ kind: 'vault-secret', name, store: 'SecretStore vault pkilab', storeType: 'secretmanagement', vault: 'pkilab', valueType: 'String', location: 'HOST01: SecretManagement vault pkilab (user operator)', ...over });

test('cleanSecret keeps names and metadata only, drops anything that looks like a value or an unknown kind', () => {
  const s = cleanSecret({ ...vaultSecret('servicenow'), value: 'hunter2', secret: 'x', password: 'y' }, 'HOST01');
  assert.equal(s.name, 'servicenow');
  assert.equal(s.computer, 'HOST01');
  assert.ok(!JSON.stringify(s).includes('hunter2'), 'no value field survives');
  assert.equal(cleanSecret({ kind: 'password-dump', name: 'a', store: 'b' }), null);
  assert.equal(cleanSecret({ kind: 'vault-secret', name: '', store: 'b' }), null);
  assert.equal(s.id, 'vault-secret|host01|secretstore vault pkilab|servicenow');
});

test('rotation steps: specific for c360\'s own secrets, a copy points back at its vault secret', () => {
  assert.match(rotateSteps(cleanSecret(vaultSecret('luna-co-pin'), 'HOST01')), /role changepw.*10 wrong logins.*Set-Secret -Vault pkilab -Name luna-co-pin/s);
  assert.match(rotateSteps(cleanSecret(vaultSecret('f360-client-secret'), 'HOST01')), /New client secret.*Set-Secret -Vault pkilab -Name f360-client-secret/s);
  assert.match(rotateSteps(cleanSecret(vaultSecret('f360-client-secret'), 'HOST01'), { scriptsDir: 'D:\\site' }), /D:\\site\\Register-C360EntraCollector\.ps1" -Apply -NewSecret/);
  assert.match(rotateSteps(cleanSecret(vaultSecret('c360-defender-secret'), 'HOST01')), /pwsh -File \.\\tools\\Register-C360DefenderApp\.ps1/);
  assert.match(rotateSteps(cleanSecret(vaultSecret('c360-defender-secret'), 'HOST01'), { hostRepo: 'D:\\c360' }), /pwsh -File D:\\c360\\tools\\Register-C360DefenderApp\.ps1/);
  assert.match(rotateSteps(cleanSecret(vaultSecret('ca-admin'), 'HOST01')), /On HOST01|on HOST01/);
  const file = cleanSecret({ kind: 'secret-file', name: 'luna-co-pin', store: 'C:\\c360\\secrets', storeType: 'file', copyOf: { vault: 'pkilab', name: 'luna-co-pin' } }, 'HOST01');
  assert.match(rotateSteps(file), /Copy of vault secret luna-co-pin.*Initialize-C360Host/);
  assert.match(rotateSteps(cleanSecret({ kind: 'keyvault-secret', name: 'e360-cert', store: 'Key Vault kv-contoso', storeType: 'azure-keyvault', tenant: 't' }, 'H')), /az keyvault secret set --vault-name kv-contoso --name e360-cert/);
});

test('inventory: one Secrets list with host vaults, files, Key Vault and Entra credentials; status and age computed', () => {
  const entra = { schema: 'c360.envelope/1', collector: 'entra', host: 'HOST01', collectedAt: '2026-11-15T00:00:00Z', certificates: [], keys: [], credentials: [{
    id: 'f360:entra:tid:app:k1', type: 'app-client-secret', name: 'c360 collector', status: 'ok', expiresAt: '2027-11-16T00:00:00Z', createdAt: '2026-11-16T00:00:00Z',
    app: { name: 'C360-Collector', appId: '11111111-2222-3333-4444-555555555555' }, tenant: { id: 'tid', name: 'Contoso' } }] };
  const inv = buildInventory([
    env('secrets', [vaultSecret('ca-admin'), vaultSecret('servicenow'),
      { kind: 'secret-file', name: 'luna-co-pin', store: 'C:\\c360\\secrets', storeType: 'file', updatedAt: '2025-01-01T00:00:00Z', copyOf: { vault: 'pkilab', name: 'luna-co-pin' } }]),
    env('keyvault', [{ kind: 'keyvault-secret', name: 'old', store: 'Key Vault kv-contoso-01', storeType: 'azure-keyvault', tenant: 'tid', expiresAt: '2026-11-01T00:00:00Z' }]),
    entra
  ], NOW);
  assert.equal(inv.secrets.length, 5);
  assert.equal(inv.secrets[0].name, 'old');
  assert.equal(inv.secrets[0].status, 'expired');
  assert.equal(inv.secrets[0].scope, 'Azure tenant tid');
  const entraRow = inv.secrets.find(r => r.kind === 'app-client-secret');
  assert.equal(entraRow.where, 'Entra app C360-Collector');
  assert.equal(inv.secrets.find(r => r.name === 'ca-admin').status, 'unknown');
  assert.equal(inv.summary.secrets.total, 5);
  assert.equal(inv.summary.secrets.stale, 1, 'the file last changed 2025-01-01 is a year old');
  assert.equal(inv.summary.secrets.byKind['vault-secret'], 2);
  assert.equal(inv.collectors.find(c => c.collector === 'secrets').secrets, 3);
  assert.deepEqual(validateEnvelope(env('secrets', {})), ['secrets must be an array']);
  assert.equal(summarizeSecrets(secretRows([], [], NOW)).total, 0);
});

const KV_ENV = { C360_KEYVAULTS: 'kv-contoso-01, bad name!', F360_TENANT_ID: 'tid', F360_CLIENT_ID: 'cid', F360_CLIENT_SECRET: 's3cr3t', C360_HOST: 'HOST01' };
const json = (status, body) => ({ ok: status < 400, status, json: async () => body });

test('keyvault: list calls only, follows nextLink inside the vault, skips certificate-backing secrets, never GETs a value', async () => {
  assert.deepEqual(keyVaultNames(KV_ENV), ['kv-contoso-01']);
  const calls = [];
  const base = 'https://kv-contoso-01.vault.azure.net';
  const fetchImpl = async (url, opts = {}) => {
    calls.push(url);
    if (url.includes('login.microsoftonline.com')) { assert.match(String(opts.body), /scope=https%3A%2F%2Fvault\.azure\.net%2F\.default/); return json(200, { access_token: 'tok' }); }
    assert.equal(opts.headers.Authorization, 'Bearer tok');
    if (url === `${base}/secrets?page=2`) return json(200, { value: [{ id: `${base}/secrets/e360-cert`, managed: true, attributes: {} }], nextLink: 'https://evil.example/next' });
    if (url.startsWith(`${base}/secrets?`)) return json(200, { value: [{ id: `${base}/secrets/e360-signin`, attributes: { enabled: true, created: 1760000000, updated: 1760000000, exp: 1790000000 }, contentType: 'text/plain' }], nextLink: `${base}/secrets?page=2` });
    if (url.startsWith(`${base}/keys?`)) return json(200, { value: [{ kid: `${base}/keys/signing`, attributes: { enabled: true } }] });
    if (url.startsWith(`${base}/certificates?`)) return json(200, { value: [{ id: `${base}/certificates/e360-cert`, x5t: Buffer.from('ab'.repeat(20), 'hex').toString('base64url'), attributes: { exp: 1790000000 } }] });
    throw new Error(`unexpected ${url}`);
  };
  const e = await collectKeyVaults({ env: KV_ENV, now: () => NOW, fetchImpl });
  assert.deepEqual(validateEnvelope(e), []);
  assert.deepEqual(e.errors, []);
  assert.deepEqual(e.secrets.map(s => `${s.kind}:${s.name}`), ['keyvault-secret:e360-signin', 'keyvault-key:signing', 'keyvault-certificate:e360-cert']);
  assert.equal(e.secrets[0].expiresAt, new Date(1790000000 * 1000).toISOString());
  assert.equal(e.secrets[2].valueType, `SHA-1 ${'AB'.repeat(20)}`);
  assert.ok(!calls.some(u => u.includes('evil.example')), 'nextLink outside the vault is not followed');
  assert.ok(calls.filter(u => u.includes('vault.azure.net')).every(u => /\/(secrets|keys|certificates)\?/.test(u)), 'only list URLs');
});

test('keyvault: 403 explains the missing role, errors never echo the client secret, no vaults = off', async () => {
  const fetchImpl = async url => url.includes('login') ? json(200, { access_token: 't' }) : json(403, { error: { message: 'Caller is not authorized' } });
  const e = await collectKeyVaults({ env: KV_ENV, now: () => NOW, fetchImpl });
  assert.equal(e.errors.length, 1, 'stops at the first 403 for a vault');
  assert.match(e.errors[0], /HTTP 403.*Key Vault Reader/);
  const bad = await collectKeyVaults({ env: KV_ENV, now: () => NOW, fetchImpl: async () => json(401, { error: 'invalid_client', error_description: 'secret s3cr3t is wrong' }) });
  assert.match(bad.errors[0], /sign-in for Key Vault failed/);
  assert.doesNotMatch(bad.errors[0], /s3cr3t/);
  const off = await collectKeyVaults({ env: {}, now: () => NOW, fetchImpl: async () => { throw new Error('no calls'); } });
  assert.deepEqual(off.secrets, []);
  assert.deepEqual(off.errors, []);
});

test('keyvault: a vault that does not exist yet is one clear error, and the other vaults still list', async () => {
  const env = { ...KV_ENV, C360_KEYVAULTS: 'kv-real,kv-not-made-yet' };
  const fetchImpl = async url => {
    if (url.includes('login')) return json(200, { access_token: 't' });
    if (url.includes('kv-not-made-yet')) { const e = new TypeError('fetch failed'); e.cause = { code: 'ENOTFOUND' }; throw e; }
    return json(200, { value: url.includes('/secrets') ? [{ id: 'https://kv-real.vault.azure.net/secrets/one', attributes: {} }] : [] });
  };
  const e = await collectKeyVaults({ env, now: () => NOW, fetchImpl });
  assert.deepEqual(e.secrets.map(s => s.name), ['one']);
  assert.equal(e.errors.length, 1, 'one line for the missing vault, not one per collection');
  assert.match(e.errors[0], /kv-not-made-yet\.vault\.azure\.net does not resolve: the vault does not exist yet/);
  assert.doesNotMatch(e.errors[0], /fetch failed/);
});

test('scheduler runs keyvault in Node, never hands it to PowerShell', async () => {
  let pwsh = null;
  const s = createScheduler({ root: '/x', minutes: 0, sources: 'ct,keyvault', run: async (r, src) => { pwsh = src; return { code: 0, output: 'ct ok' }; },
    runEntra: async () => 'never', runKeyVault: async () => 'keyvault: 3 names' });
  const last = await s.collect();
  assert.equal(pwsh, 'ct');
  assert.match(last.output, /^keyvault: 3 names\nct ok$/);
});

test('host collector: secrets source registered, reads names only, and the Windows task runs it', () => {
  const src = readFileSync(new URL('../collectors/sources/secrets.ps1', import.meta.url), 'utf8');
  const code = src.split('\n').filter(l => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(code, /Get-Secret\s/, 'never calls Get-Secret');
  assert.doesNotMatch(code, /Get-Content (?!\$envFile)|ReadAll|\[IO\.File\]::Read/, 'never opens a secret file (only .env)');
  assert.match(readFileSync(new URL('../collectors/Invoke-C360Collect.ps1', import.meta.url), 'utf8'), /'servicenow', 'secrets'/);
  const init = readFileSync(new URL('../scripts/Initialize-C360Host.ps1', import.meta.url), 'utf8');
  assert.match(init, /'windows,servicenow,secrets'/);
  // C360_SERVICENOW=off drops ServiceNow but the secrets list still runs.
  assert.match(init, /\$snOff\) \{ 'windows,secrets' \}/);
  assert.match(init, /-Source \$sources /);
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /href="#secrets" data-tab="secrets"><span data-nav-icon="key-round"><\/span>Secrets</);
  assert.match(readFileSync(new URL('../public/app.js', import.meta.url), 'utf8'), /TAB_ALIASES = \{ entra: 'secrets' \}/);
});
