import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { entraSettings, cleanCredential, credentialNow, collectEntra, writeEnvelope } from '../server/entra.mjs';
import { buildInventory, validateEnvelope } from '../server/model.mjs';
import { createScheduler, splitSources } from '../server/scheduler.mjs';

const NOW = new Date('2026-11-16T00:00:00Z');
const item = (over = {}) => ({
  id: 'f360:entra:tid:11111111-2222-3333-4444-555555555555:app:k1', type: 'app-client-secret', name: 'ci secret', status: 'ok',
  daysLeft: 99, expiresAt: '2026-12-01T00:00:00Z', createdAt: '2026-01-01T00:00:00Z', thumbprint: null, keyId: 'k1',
  source: 'tenant-scan', observedAt: '2026-11-15T00:00:00Z',
  app: { f360Id: null, name: 'Payroll', protocol: 'oidc', environment: null, owner: null, appId: '11111111-2222-3333-4444-555555555555', objectId: null, servicePrincipalId: null, missingFromTenant: false },
  tenant: { id: 'tid', name: 'Contoso', domain: 'contoso.example', platform: 'entra' },
  manageUrl: 'https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Credentials/appId/11111111-2222-3333-4444-555555555555',
  ...over });

test('settings: no tenant = sample; tenant needs client id + secret; secret can come from a file', () => {
  assert.equal(entraSettings({}).mode, 'sample');
  const half = entraSettings({ F360_TENANT_ID: 't' });
  assert.equal(half.mode, 'incomplete');
  assert.equal(half.problems.length, 2);
  const dir = mkdtempSync(path.join(os.tmpdir(), 'c360-entra-'));
  writeFileSync(path.join(dir, 's'), 'shh\n');
  const s = entraSettings({ F360_TENANT_ID: 't', F360_CLIENT_ID: 'c', F360_CLIENT_SECRET_FILE: path.join(dir, 's') });
  assert.equal(s.mode, 'secret');
  assert.equal(s.clientSecret, 'shh');
  writeFileSync(path.join(dir, 'empty'), '');
  assert.equal(entraSettings({ F360_TENANT_ID: 't', F360_CLIENT_ID: 'c', F360_CLIENT_SECRET_FILE: path.join(dir, 'empty') }).mode, 'incomplete');
  assert.equal(entraSettings({ F360_TENANT_ID: 't', F360_GRAPH_TOKEN: 'x' }).mode, 'token');
});

test('cleanCredential keeps known fields and only Entra admin center links', () => {
  assert.equal(cleanCredential(item()).app.name, 'Payroll');
  assert.equal(cleanCredential(item({ manageUrl: 'https://evil.example/' })).manageUrl, null);
  assert.equal(cleanCredential(item({ id: 'nope' })), null);
  assert.equal(cleanCredential(item({ type: 'scim-token' })), null);
  assert.equal(credentialNow(cleanCredential(item()), NOW).status, 'expiring');
  assert.equal(credentialNow(cleanCredential(item({ expiresAt: '2026-11-01T00:00:00Z' })), NOW).status, 'expired');
  assert.equal(credentialNow(cleanCredential(item({ expiresAt: null })), NOW).status, 'unknown');
});

test('sample mode uses the vendored @sectechtalk/f360-collector and makes a valid envelope', async () => {
  const e = await collectEntra({ env: { C360_HOST: 'HOST1' }, now: () => NOW });
  assert.deepEqual(validateEnvelope(e), []);
  assert.equal(e.sample, true);
  assert.ok(e.credentials.length > 0, 'sample tenant has credentials');
  assert.ok(e.credentials.every(c => c.id.startsWith('f360:')));
  const dir = mkdtempSync(path.join(os.tmpdir(), 'c360-inbox-'));
  const file = writeEnvelope(e, dir);
  assert.equal(path.basename(file), 'entra-HOST1.json');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).collector, 'entra');
});

test('a real scan goes through scanEntraTenant with the client secret, and errors never echo it', async () => {
  let got;
  const lib = { scanEntraTenant: async auth => { got = auth; return { credentials: { items: [item()] } }; } };
  const env = { F360_TENANT_ID: 'tid', F360_CLIENT_ID: 'cid', F360_CLIENT_SECRET: 'p@ss', C360_HOST: 'H' };
  const e = await collectEntra({ env, now: () => NOW, lib });
  assert.deepEqual(got, { tenantId: 'tid', clientId: 'cid', clientSecret: 'p@ss' });
  assert.equal(e.sample, false);
  assert.equal(e.credentials.length, 1);
  assert.equal(e.tenant.name, 'Contoso');
  const bad = await collectEntra({ env, now: () => NOW, lib: { scanEntraTenant: async () => { throw new Error('AADSTS7000215 secret p@ss is wrong'); } } });
  assert.match(bad.errors[0], /Entra scan failed/);
  assert.doesNotMatch(bad.errors[0], /p@ss/);
});

test('inventory: credentials upsert by id (newest envelope wins), sorted expired first, counted in the summary', () => {
  const env = (collectedAt, items, host = 'H') => ({ schema: 'c360.envelope/1', collector: 'entra', host, collectedAt, certificates: [], keys: [], credentials: items });
  const inv = buildInventory([
    env('2026-11-14T00:00:00Z', [item({ name: 'old name' })]),
    env('2026-11-15T00:00:00Z', [item(), item({ id: 'f360:entra:tid:x:sp:k2', type: 'saml-signing-certificate', expiresAt: '2026-10-01T00:00:00Z', thumbprint: 'ab'.repeat(20) })])
  ], NOW);
  assert.equal(inv.entraCredentials.length, 2);
  assert.equal(inv.entraCredentials[0].status, 'expired');
  assert.equal(inv.entraCredentials[0].thumbprint, 'AB'.repeat(20));
  assert.equal(inv.entraCredentials[1].name, 'ci secret');
  assert.equal(inv.summary.entra.expired, 1);
  assert.equal(inv.summary.entra.expiring, 1);
  assert.equal(inv.summary.entra.byType['saml-signing-certificate'], 1);
  assert.equal(inv.collectors.find(c => c.collector === 'entra').credentials, 2);
  assert.equal(inv.certificates.length, 0, 'Entra credentials are not mixed into the certificate inventory');
});

test('scheduler runs entra in Node and passes only the other sources to PowerShell', async () => {
  assert.deepEqual(splitSources('ct, entra,luna'), { entra: true, keyvault: false, awscloud: false, gcpcloud: false, detections: false, digicert: false, sectigo: false, pwsh: 'ct,luna' });
  assert.deepEqual(splitSources('entra,keyvault,ct'), { entra: true, keyvault: true, awscloud: false, gcpcloud: false, detections: false, digicert: false, sectigo: false, pwsh: 'ct' });
  let pwshSources = null;
  const s = createScheduler({ root: '/x', minutes: 0, sources: 'ct,entra', run: async (r, src) => { pwshSources = src; return { code: 0, output: 'ct ok' }; },
    runEntra: async () => 'entra: 3 credentials' });
  const last = await s.collect('manual');
  assert.equal(pwshSources, 'ct');
  assert.match(last.output, /^entra: 3 credentials\nct ok$/);
  let ran = false;
  const only = createScheduler({ root: '/x', minutes: 0, sources: 'entra', run: async () => { ran = true; return { code: 0, output: '' }; }, runEntra: async () => 'e' });
  await only.collect();
  assert.equal(ran, false, 'no PowerShell run when entra is the only source');
});

test('the shared package is vendored as a file dependency, never a registry or git URL', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const dep = pkg.dependencies['@sectechtalk/f360-collector'];
  assert.match(dep, /^file:vendor\/sectechtalk-f360-collector-[\d.]+\.tgz$/);
  assert.ok(readdirSync(new URL('../vendor/', import.meta.url)).includes(dep.replace('file:vendor/', '')));
  const docker = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  assert.ok(docker.indexOf('COPY vendor ./vendor') > 0 && docker.indexOf('COPY vendor ./vendor') < docker.indexOf('RUN npm ci'), 'vendor/ is copied before npm ci');
});
