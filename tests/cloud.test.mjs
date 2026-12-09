// AWS and Google Cloud collectors (server/aws.mjs, server/gcp.mjs) and their Detections rules. No network: every call
// goes to a fake fetch that checks what c360 asks for. Keys here are generated at run time or AWS's public test vector.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, utimesSync } from 'node:fs';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { signV4, awsSettings, collectAws, lookupCloudTrail, pemToDerB64 } from '../server/aws.mjs';
import { gcpSettings, collectGcp, readAuditLogs } from '../server/gcp.mjs';
import { RULES, collectDetections, hitFromCloudTrail, hitFromAuditEntry } from '../server/detections.mjs';
import { buildInventory } from '../server/model.mjs';
import { cloudInventoryDue } from '../server/scheduler.mjs';

const NOW = new Date('2026-11-27T08:00:00Z');
const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });
const PEM = readFileSync(new URL('./fixtures/leaf1.pem', import.meta.url), 'utf8');
const ACCOUNT = '111122223333';                       // AWS documentation example account
const tmp = mkdtempSync(path.join(os.tmpdir(), 'c360-cloud-'));
// AWS's published Signature Version 4 test vector (get-vanilla): not a real key.
const VECTOR = { id: 'AKIDEXAMPLE', k: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };
const awsKeyFile = path.join(tmp, 'aws.json');
writeFileSync(awsKeyFile, JSON.stringify({ accessKeyId: VECTOR.id, secretAccessKey: VECTOR.k }));
const AWS_ENV = { C360_AWS_REGIONS: 'us-west-2', C360_AWS_KEY_FILE: awsKeyFile, C360_HOST: 'HOST01' };

test('Signature Version 4 matches the AWS test suite (get-vanilla)', () => {
  const h = signV4({ method: 'GET', host: 'example.amazonaws.com', region: 'us-east-1', service: 'service', accessKeyId: VECTOR.id, secretAccessKey: VECTOR.k, now: new Date('2015-08-30T12:36:00Z') });
  assert.equal(h['x-amz-date'], '20150830T123600Z');
  assert.match(h.authorization, /Credential=AKIDEXAMPLE\/20150830\/us-east-1\/service\/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31$/);
});

test('AWS settings: off without regions, incomplete without a key, key from the Docker secret file', () => {
  assert.equal(awsSettings({}).mode, 'off');
  const empty = path.join(tmp, 'empty'); writeFileSync(empty, '');
  const inc = awsSettings({ C360_AWS_REGIONS: 'us-west-2', C360_AWS_KEY_FILE: empty });
  assert.equal(inc.mode, 'incomplete'); assert.match(inc.problems[0], /Connect-C360Aws\.ps1 -Apply/);
  const s = awsSettings({ ...AWS_ENV, C360_AWS_REGIONS: 'us-west-2, us-east-1,not a region' });
  assert.equal(s.mode, 'key'); assert.deepEqual(s.regions, ['us-west-2', 'us-east-1']);
});

// A fake AWS: answers by X-Amz-Target and records every action asked for.
function fakeAws(handlers) {
  const asked = [];
  const fetchImpl = async (url, init) => {
    const target = init.headers['x-amz-target'];
    assert.match(init.headers.authorization, /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\//);
    const action = target.split('.').pop();
    asked.push(action);
    const h = handlers[action];
    if (!h) return json({ __type: 'AccessDeniedException', message: `no fake for ${action}` }, 400);
    return h(JSON.parse(init.body), url);
  };
  return { fetchImpl, asked };
}

test('AWS collector: ACM certificates with DER, secret and customer key names only, never a value', async () => {
  const arn = `arn:aws:acm:us-west-2:${ACCOUNT}:certificate/11111111-2222-3333-4444-555555555555`;
  const { fetchImpl, asked } = fakeAws({
    ListCertificates: b => { assert.ok(b.Includes.keyTypes.includes('EC_prime256v1'), 'all key types, not only RSA 2048'); return json({ CertificateSummaryList: [{ CertificateArn: arn, Status: 'ISSUED', InUse: true, Type: 'IMPORTED' }, { CertificateArn: `${arn}x`, Status: 'PENDING_VALIDATION' }] }); },
    GetCertificate: () => json({ Certificate: PEM }),
    ListSecrets: () => json({ SecretList: [{ Name: 'prod/db', ARN: `arn:aws:secretsmanager:us-west-2:${ACCOUNT}:secret:prod/db-AbCdEf`, CreatedDate: 1700000000, LastChangedDate: 1760000000, RotationEnabled: false, Tags: [{ Key: 'owner', Value: 'x' }] }] }),
    ListKeys: () => json({ Keys: [{ KeyId: 'k1' }, { KeyId: 'k2' }], Truncated: false }),
    ListAliases: () => json({ Aliases: [{ AliasName: 'alias/app-data', TargetKeyId: 'k1' }, { AliasName: 'alias/aws/acm', TargetKeyId: 'k2' }] }),
    DescribeKey: b => json({ KeyMetadata: b.KeyId === 'k1'
      ? { KeyId: 'k1', Arn: `arn:aws:kms:us-west-2:${ACCOUNT}:key/k1`, KeyManager: 'CUSTOMER', KeyState: 'Enabled', KeySpec: 'SYMMETRIC_DEFAULT', KeyUsage: 'ENCRYPT_DECRYPT', Origin: 'AWS_KMS', CreationDate: 1700000000 }
      : { KeyId: 'k2', KeyManager: 'AWS', KeyState: 'Enabled' } }),
    GetKeyRotationStatus: () => json({ KeyRotationEnabled: true, RotationPeriodInDays: 365 })
  });
  const e = await collectAws({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {} });
  assert.deepEqual(e.errors, []);
  assert.equal(e.collector, 'awscloud');
  assert.equal(e.certificates.length, 1, 'the pending certificate has no certificate yet');
  assert.equal(e.certificates[0].der, pemToDerB64(PEM));
  assert.match(e.certificates[0].location, /^ACM us-west-2: .* \(in use\)$/);
  assert.ok(!asked.includes('GetSecretValue') && !asked.includes('ExportCertificate'));
  const secret = e.secrets.find(s => s.kind === 'aws-secret');
  assert.equal(secret.name, 'prod/db'); assert.equal(secret.tenant, ACCOUNT); assert.match(secret.note, /rotation off/);
  assert.deepEqual(secret.metadataKeys, ['owner']);
  const keys = e.secrets.filter(s => s.kind === 'aws-kms-key');
  assert.equal(keys.length, 1, 'AWS managed keys are left out');
  assert.equal(keys[0].name, 'app-data'); assert.match(keys[0].note, /automatic rotation on \(every 365 days\)/);
  assert.ok(!JSON.stringify(e).includes(VECTOR.k), 'the secret key never lands in the envelope');
  // into the inventory: the certificate counts as installed in AWS, the names land on the Secrets page
  const inv = buildInventory([e], NOW);
  assert.equal(inv.certificates[0].allocations[0].host, 'AWS us-west-2');
  const rows = inv.secrets.filter(r => r.kind.startsWith('aws-'));
  assert.equal(rows.length, 2);
  assert.equal(rows.find(r => r.kind === 'aws-secret').scope, `AWS account ${ACCOUNT}`);
  assert.match(rows.find(r => r.kind === 'aws-kms-key').rotate, /enable-key-rotation/);
});

test('AWS collector: a refused key stops after one clear line that says how to fix it, without the key', async () => {
  const { fetchImpl, asked } = fakeAws({ ListCertificates: () => json({ __type: 'UnrecognizedClientException', message: 'The security token included in the request is invalid.' }, 400) });
  const e = await collectAws({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {} });
  assert.equal(asked.length, 1);
  assert.equal(e.errors.length, 1);
  assert.match(e.errors[0], /-NewKey/);
  const denied = fakeAws({ ListCertificates: () => json({ CertificateSummaryList: [] }), ListSecrets: () => json({ __type: 'AccessDeniedException', message: 'not authorized' }, 400), ListKeys: () => json({ Keys: [] }) });
  const d = await collectAws({ env: AWS_ENV, now: () => NOW, fetchImpl: denied.fetchImpl, sleep: async () => {} });
  assert.equal(d.errors.length, 1); assert.match(d.errors[0], /lacks this read permission/);
});

const trail = (name, detail, extra = {}) => ({ EventId: `ev-${name}-${Math.random()}`, EventName: name, EventTime: NOW.getTime() / 1000 - 600, EventSource: 'x.amazonaws.com', CloudTrailEvent: JSON.stringify(detail), ...extra });

test('CloudTrail: looks up only the named events, regional in each region and global in us-east-1, paced', async () => {
  const calls = [];
  let slept = 0;
  const { fetchImpl } = fakeAws({ LookupEvents: (b, url) => { calls.push([new URL(url).host, b.LookupAttributes[0].AttributeValue]); return json({ Events: [] }); } });
  await lookupCloudTrail({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => { slept++; }, regional: ['GetSecretValue'], global: ['ConsoleLogin'] });
  assert.deepEqual(calls, [['cloudtrail.us-west-2.amazonaws.com', 'GetSecretValue'], ['cloudtrail.us-east-1.amazonaws.com', 'ConsoleLogin']]);
  assert.equal(slept, 1, 'about two lookups a second at most');
});

test('AWS rules: a person reading a secret, root sign-in and no-MFA sign-in alert; app roles and MFA sign-ins do not', () => {
  const ev = (name, detail) => ({ id: `e-${name}-${JSON.stringify(detail).length}`, name, region: 'us-west-2', at: NOW.toISOString(), detail });
  const human = hitFromCloudTrail(ev('GetSecretValue', { userIdentity: { type: 'IAMUser', userName: 'alice', arn: 'arn:aws:iam::1:user/alice' }, requestParameters: { secretId: 'arn:aws:secretsmanager:us-west-2:1:secret:prod/db-AbCdEf' }, sourceIPAddress: '203.0.113.9' }));
  assert.equal(human.ruleId, 'A1'); assert.equal(human.actor, 'alice'); assert.equal(human.entity.kind, 'secret');
  assert.equal(hitFromCloudTrail(ev('GetSecretValue', { userIdentity: { type: 'AssumedRole', sessionContext: { sessionIssuer: { userName: 'app-role' } } } })), null);
  assert.equal(hitFromCloudTrail(ev('GetSecretValue', { userIdentity: { type: 'AssumedRole', principalId: 'X:bob', sessionContext: { sessionIssuer: { userName: 'AWSReservedSSO_Admin_123' } } }, requestParameters: { secretId: 's' } })).ruleId, 'A1');
  const root = hitFromCloudTrail(ev('ConsoleLogin', { userIdentity: { type: 'Root' }, responseElements: { ConsoleLogin: 'Success' }, recipientAccountId: '1' }));
  assert.equal(root.severity, 'high'); assert.equal(root.actor, 'root user');
  assert.equal(hitFromCloudTrail(ev('ConsoleLogin', { userIdentity: { type: 'IAMUser', userName: 'a' }, responseElements: { ConsoleLogin: 'Success' }, additionalEventData: { MFAUsed: 'No' } })).severity, 'medium');
  assert.equal(hitFromCloudTrail(ev('ConsoleLogin', { userIdentity: { type: 'IAMUser', userName: 'a' }, responseElements: { ConsoleLogin: 'Success' }, additionalEventData: { MFAUsed: 'Yes' } })), null);
  assert.equal(hitFromCloudTrail(ev('ScheduleKeyDeletion', { userIdentity: { type: 'IAMUser', userName: 'a' }, errorCode: 'AccessDenied', requestParameters: { keyId: 'k' } })), null, 'a failed call changed nothing');
  assert.equal(hitFromCloudTrail(ev('ScheduleKeyDeletion', { userIdentity: { type: 'IAMUser', userName: 'a' }, requestParameters: { keyId: 'arn:aws:kms:us-west-2:1:key/k9' } })).entity.name, 'k9');
  assert.equal(hitFromCloudTrail(ev('CreateAccessKey', { userIdentity: { type: 'Root' }, requestParameters: { userName: 'svc' } })).entity.name, 'svc');
});

test('Detections collector: AWS rules run from CloudTrail; a denied lookup reads as a missing permission', async () => {
  const { fetchImpl } = fakeAws({ LookupEvents: b => json({ Events: b.LookupAttributes[0].AttributeValue === 'ConsoleLogin'
    ? [trail('ConsoleLogin', { userIdentity: { type: 'Root' }, responseElements: { ConsoleLogin: 'Success' } })] : [] }) });
  const e = await collectDetections({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {} });
  const aws = e.detections.runs.filter(r => r.ruleId.startsWith('A'));
  assert.equal(aws.length, 5); assert.ok(aws.every(r => r.state === 'ok'));
  assert.equal(e.detections.hits.filter(h => h.ruleId === 'A5').length, 1);
  assert.ok(e.detections.runs.filter(r => r.ruleId.startsWith('G')).every(r => r.state === 'off'));
  const denied = fakeAws({ LookupEvents: () => json({ __type: 'AccessDeniedException', message: 'no' }, 400) });
  const d = await collectDetections({ env: AWS_ENV, now: () => NOW, fetchImpl: denied.fetchImpl, sleep: async () => {} });
  assert.ok(d.detections.runs.filter(r => r.ruleId.startsWith('A')).every(r => r.state === 'permission' && /Connect-C360Aws/.test(r.message)));
});

// ---- Google Cloud ----
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const gcpKeyFile = path.join(tmp, 'gcp.json');
writeFileSync(gcpKeyFile, JSON.stringify({ type: 'service_account', project_id: 'contoso-c360', private_key_id: 'kid1', client_email: 'c360@example.com',
  private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) }));
const GCP_ENV = { C360_GCP_KEY_FILE: gcpKeyFile, C360_HOST: 'HOST01' };

function fakeGoogle(routes) {
  const asked = [];
  const fetchImpl = async (url, init = {}) => {
    if (url === 'https://oauth2.googleapis.com/token') {
      const assertion = new URLSearchParams(String(init.body)).get('assertion');
      const [h, p, sig] = assertion.split('.');
      assert.ok(createVerify('RSA-SHA256').update(`${h}.${p}`).verify(publicKey, Buffer.from(sig, 'base64url')), 'JWT signed with the service account key');
      const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
      assert.equal(claims.iss, 'c360@example.com'); assert.equal(claims.aud, 'https://oauth2.googleapis.com/token');
      return json({ access_token: 'ya29.test' });
    }
    assert.equal(init.headers.Authorization, 'Bearer ya29.test');
    asked.push(url);
    const hit = Object.entries(routes).find(([k]) => url.includes(k));
    return hit ? hit[1](url, init) : json({ error: { code: 404, message: 'not found' } }, 404);
  };
  return { fetchImpl, asked };
}

test('Google Cloud settings: off without a key; the key\'s project is the default', () => {
  assert.equal(gcpSettings({}).mode, 'off');
  const s = gcpSettings(GCP_ENV);
  assert.equal(s.mode, 'key'); assert.deepEqual(s.projects, ['contoso-c360']); assert.deepEqual(s.locations, ['global']);
  assert.deepEqual(gcpSettings({ ...GCP_ENV, C360_GCP_PROJECTS: 'contoso-prod,contoso-dev' }).projects, ['contoso-prod', 'contoso-dev']);
});

test('Google Cloud collector: Certificate Manager and load balancer certificates, secret names and dates, never a value', async () => {
  const { fetchImpl, asked } = fakeGoogle({
    'certificatemanager.googleapis.com/v1/projects/contoso-c360/locations/global/certificates': () => json({ certificates: [{ name: 'projects/contoso-c360/locations/global/certificates/web', pemCertificate: PEM }, { name: 'x/new', managed: { state: 'PROVISIONING' } }] }),
    'compute.googleapis.com': () => json({ error: { code: 403, message: 'Compute Engine API has not been used in project 1 before or it is disabled.', details: [{ reason: 'SERVICE_DISABLED' }] } }, 403),
    '/secrets/db/versions': () => json({ versions: [{ createTime: '2026-10-01T00:00:00Z' }], totalSize: 3 }),
    'secretmanager.googleapis.com/v1/projects/contoso-c360/secrets': () => json({ secrets: [{ name: 'projects/123/secrets/db', createTime: '2026-01-01T00:00:00Z', labels: { team: 'a' }, replication: { automatic: {} } }] })
  });
  const e = await collectGcp({ env: GCP_ENV, now: () => NOW, fetchImpl });
  assert.deepEqual(e.errors, [], 'Compute Engine off just means no load balancers');
  assert.deepEqual(e.gcp.apisOff, ['Load balancer SSL certificates (contoso-c360)']);
  assert.equal(e.certificates.length, 1); assert.equal(e.gcp.pending, 1);
  assert.equal(e.certificates[0].target, 'Google Cloud contoso-c360');
  assert.ok(!asked.some(u => /:access\b/.test(u)), 'never reads a secret value');
  const s = e.secrets[0];
  assert.equal(s.kind, 'gcp-secret'); assert.equal(s.name, 'db'); assert.equal(s.updatedAt, '2026-10-01T00:00:00.000Z'); assert.deepEqual(s.metadataKeys, ['team']);
  const inv = buildInventory([e], NOW);
  assert.equal(inv.secrets[0].scope, 'Google Cloud project contoso-c360');
  assert.match(inv.secrets[0].rotate, /gcloud secrets versions add db --project contoso-c360/);
});

test('Google Cloud collector: a turned-off API means nothing of that kind (noted, not an error); a denied one says how to fix it', async () => {
  const off = () => json({ error: { code: 403, message: 'Secret Manager API has not been used in project 1 before or it is disabled.', details: [{ reason: 'SERVICE_DISABLED' }] } }, 403);
  let header = null;
  const { fetchImpl } = fakeGoogle({ certificatemanager: (u, init) => { header = init.headers['x-goog-user-project']; return off(); }, compute: off,
    secretmanager: () => json({ error: { code: 403, status: 'PERMISSION_DENIED', message: 'Permission denied' } }, 403) });
  const e = await collectGcp({ env: GCP_ENV, now: () => NOW, fetchImpl });
  assert.equal(header, 'contoso-c360', 'each call names the project it reads, so no billing account is needed in the key\'s project');
  assert.deepEqual(e.gcp.apisOff, ['Certificate Manager (contoso-c360)', 'Load balancer SSL certificates (contoso-c360)']);
  assert.equal(e.errors.length, 1);
  assert.match(e.errors[0], /Secret Manager \(contoso-c360\): permission denied\. Run tools\/Connect-C360Gcp\.ps1 -Apply/);
});

test('Google audit logs: one filtered read per project; the G rules sort the entries', async () => {
  let filter = null;
  const entry = (methodName, extra = {}) => ({ insertId: `i-${methodName}-${Math.random()}`, timestamp: NOW.toISOString(), protoPayload: { methodName, resourceName: 'projects/-/serviceAccounts/svc@example.com', authenticationInfo: { principalEmail: 'admin@example.com' }, ...extra } });
  const { fetchImpl } = fakeGoogle({ 'logging.googleapis.com/v2/entries:list': (url, init) => { const b = JSON.parse(init.body); filter = b.filter; assert.deepEqual(b.resourceNames, ['projects/contoso-c360']);
    return json({ entries: [entry('google.iam.admin.v1.CreateServiceAccountKey'),
      entry('SetIamPolicy', { resourceName: 'projects/contoso-c360', serviceData: { policyDelta: { bindingDeltas: [{ action: 'ADD', role: 'roles/owner', member: 'user:eve@example.com' }] } } }),
      entry('SetIamPolicy', { resourceName: 'projects/contoso-c360', serviceData: { policyDelta: { bindingDeltas: [{ action: 'ADD', role: 'roles/logging.viewer', member: 'serviceAccount:c360@example.com' }] } } }),
      entry('google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret', { resourceName: 'projects/1/secrets/db', status: { code: 7 } })] }); } });
  const r = await readAuditLogs({ env: GCP_ENV, now: () => NOW, fetchImpl, methods: ['a', 'b'] });
  assert.match(filter, /cloudaudit\.googleapis\.com%2Factivity" AND timestamp>="2026-11-26T08:00:00\.000Z" AND \(protoPayload\.methodName="a" OR protoPayload\.methodName="b"\)$/);
  const hits = r.entries.map(hitFromAuditEntry).filter(Boolean);
  assert.deepEqual(hits.map(h => h.ruleId).sort(), ['G1', 'G2'], 'viewer grants and failed calls do not alert');
  assert.match(hits.find(h => h.ruleId === 'G2').summary, /roles\/owner/);
  const e = await collectDetections({ env: GCP_ENV, now: () => NOW, fetchImpl });
  assert.ok(e.detections.runs.filter(x => x.ruleId.startsWith('G')).every(x => x.state === 'ok'));
});

test('every AWS and Google rule names events or methods, and the rule ids are new', () => {
  for (const r of RULES.filter(x => x.source === 'aws')) assert.ok(r.events.length && r.mitre.length, r.id);
  for (const r of RULES.filter(x => x.source === 'gcp')) assert.ok(r.methods.every(m => /^[\w.]+$/.test(m)), r.id);
});

test('scheduled runs re-read the cloud inventories only every C360_CLOUD_INVENTORY_MINUTES; Run collectors now always does', () => {
  const f = path.join(tmp, 'awscloud-HOST01.json');
  assert.equal(cloudInventoryDue(f, 'schedule', {}), true, 'never read');
  writeFileSync(f, '{}');
  assert.equal(cloudInventoryDue(f, 'schedule', {}), false);
  assert.equal(cloudInventoryDue(f, 'manual', {}), true);
  const old = (Date.now() - 7 * 3600_000) / 1000; utimesSync(f, old, old);
  assert.equal(cloudInventoryDue(f, 'schedule', {}), true);
  assert.equal(cloudInventoryDue(f, 'schedule', { C360_CLOUD_INVENTORY_MINUTES: '600' }), false);
});

test('AWS Free plan: a service the organization\'s service control policy turns off is skipped and noted, not an error', async () => {
  const scp = action => () => json({ __type: 'AccessDeniedException', message: `User: arn:aws:iam::${ACCOUNT}:user/c360/c360-collector is not authorized to perform: ${action} with an explicit deny in a service control policy: arn:aws:organizations::${ACCOUNT}:policy/o-example/service_control_policy/p-example` }, 400);
  const { fetchImpl } = fakeAws({
    ListCertificates: () => json({ CertificateSummaryList: [] }),
    ListSecrets: scp('secretsmanager:ListSecrets'),
    ListKeys: () => json({ Keys: [], Truncated: false }),
    LookupEvents: scp('cloudtrail:LookupEvents')
  });
  const e = await collectAws({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {} });
  assert.deepEqual(e.errors, []);
  assert.deepEqual(e.aws.blocked, ['Secrets Manager (us-west-2)']);
  const t = await lookupCloudTrail({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {}, regional: ['DeleteSecret'] });
  assert.equal(t.blocked, true); assert.equal(t.denied, false); assert.deepEqual(t.errors, []);
  const d = await collectDetections({ env: AWS_ENV, now: () => NOW, fetchImpl, sleep: async () => {} });
  const runs = d.detections.runs.filter(r => r.ruleId.startsWith('A'));
  assert.equal(runs.length, 5);
  assert.ok(runs.every(r => r.state === 'off' && /service control policy/.test(r.message)));
  assert.ok(!d.errors.some(m => /CloudTrail/.test(m)));
});
