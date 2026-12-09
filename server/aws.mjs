// AWS collector: certificates in AWS Certificate Manager (ACM), and the NAMES and dates of Secrets Manager secrets and
// customer-managed KMS keys, in the regions you list. Also reads CloudTrail event history for the Detections page.
// Read-only: every call is a List/Describe/Get-certificate or LookupEvents call, signed with Signature Version 4 by this
// file (no AWS SDK). It never calls secretsmanager:GetSecretValue or acm:ExportCertificate, and the IAM policy that
// tools/Connect-C360Aws.ps1 creates denies both. acm:GetCertificate returns the PUBLIC certificate and chain only.
//
// Cost: ACM and CloudTrail event history (LookupEvents) calls are free. KMS calls fall inside the KMS free tier
// (20,000 requests a month). Secrets Manager bills API calls at $0.05 per 10,000; c360 lists secrets once every
// C360_CLOUD_INVENTORY_MINUTES (default 360), about 120 calls a month per region: well under one cent.
//
// Settings (environment, from .env):
//   C360_AWS_REGIONS    regions, comma-separated (e.g. us-east-1,us-west-2). Empty = collector off.
//   C360_AWS_KEY_FILE   file holding {"accessKeyId": "...", "secretAccessKey": "..."} (Docker secret aws_collector,
//                       written by scripts/Initialize-C360Host.ps1 from the vault secret aws-c360-collector)
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const AWS_COLLECTOR = 'awscloud';
export const AWS_SETUP = 'tools/Connect-C360Aws.ps1';
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d{1,2}$/;
const ACM_KEY_TYPES = ['RSA_1024', 'RSA_2048', 'RSA_3072', 'RSA_4096', 'EC_prime256v1', 'EC_secp384r1', 'EC_secp521r1'];
const TARGETS = {
  acm: 'CertificateManager.', secretsmanager: 'secretsmanager.', kms: 'TrentService.',
  cloudtrail: 'com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.'
};

const str = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
// AWS JSON APIs send dates as seconds since 1970 (with a fraction).
export const isoFromEpoch = s => (Number.isFinite(s) ? new Date(s * 1000).toISOString() : (typeof s === 'string' && !Number.isNaN(Date.parse(s)) ? new Date(s).toISOString() : null));
const accountOf = arn => (String(arn || '').match(/^arn:aws[\w-]*:[\w-]+:[\w-]*:(\d{12}):/) || [])[1] || null;

// The first certificate of a PEM text as base64 DER, or null.
export function pemToDerB64(pem) {
  const m = String(pem || '').match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
  return m ? m[1].replace(/\s+/g, '') : null;
}

export function awsRegions(env = process.env) {
  return [...new Set(String(env.C360_AWS_REGIONS || '').split(/[,;\s]+/).map(s => s.trim().toLowerCase()).filter(s => REGION.test(s)))];
}

// Which sign-in the environment allows: 'off' (no regions), 'incomplete' (regions but no usable key) or 'key'.
export function awsSettings(env = process.env) {
  const regions = awsRegions(env);
  if (!regions.length) return { mode: 'off', regions, problems: [] };
  let accessKeyId = String(env.AWS_ACCESS_KEY_ID || '').trim(), secretAccessKey = String(env.AWS_SECRET_ACCESS_KEY || '').trim();
  const problems = [];
  if ((!accessKeyId || !secretAccessKey) && env.C360_AWS_KEY_FILE) {
    let text = '';
    try { text = readFileSync(env.C360_AWS_KEY_FILE, 'utf8').trim(); } catch (err) { if (err.code !== 'ENOENT') problems.push(`can't read C360_AWS_KEY_FILE (${err.code || 'error'})`); }
    if (text) {
      try {
        const j = JSON.parse(text), k = j.AccessKey || j;
        accessKeyId = String(k.accessKeyId || k.AccessKeyId || '').trim();
        secretAccessKey = String(k.secretAccessKey || k.SecretAccessKey || '').trim();
      } catch { problems.push('C360_AWS_KEY_FILE is not JSON with accessKeyId and secretAccessKey'); }
    }
  }
  if (!accessKeyId || !secretAccessKey) {
    if (!problems.length) problems.push(`no AWS access key yet (run ${AWS_SETUP} -Apply on the Docker host)`);
    return { mode: 'incomplete', regions, problems };
  }
  return { mode: 'key', regions, accessKeyId, secretAccessKey, problems };
}

// ---- Signature Version 4 ----
const sha256hex = s => createHash('sha256').update(s).digest('hex');
const hmac = (k, s) => createHmac('sha256', k).update(s).digest();
export function signV4({ method = 'POST', host, path = '/', query = '', headers = {}, body = '', region, service, accessKeyId, secretAccessKey, now = new Date() }) {
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const date = amzDate.slice(0, 8);
  const all = { ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)])), host, 'x-amz-date': amzDate };
  const names = Object.keys(all).sort();
  const canonicalHeaders = names.map(k => `${k}:${all[k].trim().replace(/\s+/g, ' ')}\n`).join('');
  const signedHeaders = names.join(';');
  const canonicalRequest = [method, path, query, canonicalHeaders, signedHeaders, sha256hex(body)].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonicalRequest)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, date), region), service), 'aws4_request');
  const signature = createHmac('sha256', key).update(stringToSign).digest('hex');
  return { ...all, authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}` };
}

const defaultSleep = ms => new Promise(r => setTimeout(r, ms));

// One AWS JSON 1.1 call. Errors carry .code (the AWS error type) and .status; throttling is retried twice.
export async function awsCall(ctx, region, service, action, payload = {}) {
  const host = `${service}.${region}.amazonaws.com`;
  const body = JSON.stringify(payload);
  for (let attempt = 0; ; attempt++) {
    const headers = signV4({ host, body, region, service, accessKeyId: ctx.s.accessKeyId, secretAccessKey: ctx.s.secretAccessKey, now: ctx.now(),
      headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `${TARGETS[service]}${action}` } });
    delete headers.host;   // fetch sets Host itself
    let res;
    try { res = await ctx.fetchImpl(`https://${host}/`, { method: 'POST', headers, body }); }
    catch (e) { const err = new Error(`${service} ${region}: network error ${e?.cause?.code || e?.code || String(e?.message || e)}`); err.status = 0; err.code = 'Network'; throw err; }
    const j = await res.json().catch(() => ({}));
    if (res.ok) return j;
    const code = String(j.__type || '').split('#').pop() || `HTTP${res.status}`;
    if (/Throttl|TooManyRequests|RateExceeded/i.test(code) && attempt < 2) { await ctx.sleep(1000 * (attempt + 1)); continue; }
    const err = new Error(`${service} ${region} ${action}: ${code}${j.message || j.Message ? `: ${str(j.message || j.Message, 300)}` : ''}`);
    err.status = res.status; err.code = code; err.service = service;
    throw err;
  }
}
const isDenied = err => /AccessDenied|NotAuthorized|UnauthorizedOperation/i.test(err.code || '');
// An explicit deny in an AWS Organizations service control policy (the AWS Free plan has one that turns some services
// off, Secrets Manager among them). The IAM policy can't change that, so c360 skips the service instead of failing.
const SERVICE_NAME = { acm: 'ACM', secretsmanager: 'Secrets Manager', kms: 'KMS', cloudtrail: 'CloudTrail' };
export const isOrgBlocked = err => isDenied(err) && /service control policy|organizations/i.test(err.message || '');
const isBadKey = err => /UnrecognizedClient|InvalidClientTokenId|InvalidSignature|SignatureDoesNotMatch|IncompleteSignature/i.test(err.code || '');
function explain(err) {
  if (isOrgBlocked(err)) return `${err.service || 'this service'} is turned off for this AWS account by an organization service control policy (on the AWS Free plan some services stay off until you upgrade the plan); c360 skips it`;
  if (isBadKey(err)) return `${err.message} (AWS does not accept the collector's access key: run ${AWS_SETUP} -Apply -NewKey on the Docker host)`;
  if (isDenied(err)) return `${err.message} (the c360-collector IAM user lacks this read permission: run ${AWS_SETUP} -Apply again to reset its policy)`;
  return err.message;
}

async function pages(fn, max = 50) {
  const out = [];
  let token;
  for (let i = 0; i < max; i++) {
    const r = await fn(token);
    out.push(...r.items);
    token = r.next;
    if (!token) break;
  }
  return out;
}

// ---- inventory ----
async function acmCertificates(ctx, region, envelope) {
  const list = await pages(async next => {
    const r = await awsCall(ctx, region, 'acm', 'ListCertificates', { MaxItems: 500, Includes: { keyTypes: ACM_KEY_TYPES }, ...(next ? { NextToken: next } : {}) });
    return { items: r.CertificateSummaryList || [], next: r.NextToken };
  });
  let pending = 0;
  for (const c of list.slice(0, 2000)) {
    const arn = str(c.CertificateArn, 300);
    if (!arn) continue;
    if (!['ISSUED', 'EXPIRED', 'REVOKED', 'INACTIVE'].includes(c.Status)) { pending++; continue; }   // no certificate yet
    let pem;
    try { pem = (await awsCall(ctx, region, 'acm', 'GetCertificate', { CertificateArn: arn })).Certificate; }
    catch (err) { if (isOrgBlocked(err)) throw err; envelope.errors.push(explain(err)); if (isDenied(err) || isBadKey(err)) return; continue; }
    const der = pemToDerB64(pem);
    if (!der) continue;
    const inUse = c.InUse === true ? ' (in use)' : '';
    envelope.certificates.push({ der, location: `ACM ${region}: ${arn.split('/').pop()}${inUse}`, target: `AWS ${region}`,
      status: c.Status === 'REVOKED' ? 'Revoked' : null });
    envelope.aws.acm.push({ arn, region, type: str(c.Type, 40), status: str(c.Status, 40), inUse: c.InUse === true, renewal: str(c.RenewalEligibility, 40) });
  }
  if (pending) envelope.aws.pending += pending;
}

async function secretsManager(ctx, region, envelope) {
  const list = await pages(async next => {
    const r = await awsCall(ctx, region, 'secretsmanager', 'ListSecrets', { MaxResults: 100, ...(next ? { NextToken: next } : {}) });
    return { items: r.SecretList || [], next: r.NextToken };
  }, 20);
  for (const s of list) {
    const name = str(s.Name, 300), arn = str(s.ARN, 400);
    if (!name || !arn) continue;
    const rotation = s.RotationEnabled ? `rotation on${s.NextRotationDate ? `, next ${isoFromEpoch(s.NextRotationDate)?.slice(0, 10)}` : ''}` : 'rotation off';
    envelope.secrets.push({ kind: 'aws-secret', storeType: 'aws-secretsmanager', name, store: `AWS Secrets Manager ${region}`, tenant: accountOf(arn), vault: region,
      location: arn, createdAt: isoFromEpoch(s.CreatedDate), updatedAt: isoFromEpoch(s.LastChangedDate) || isoFromEpoch(s.CreatedDate), expiresAt: null,
      enabled: s.DeletedDate ? false : true, metadataKeys: (s.Tags || []).map(t => t?.Key).filter(Boolean).slice(0, 20),
      note: `${rotation}${s.DeletedDate ? `; scheduled for deletion (${isoFromEpoch(s.DeletedDate)?.slice(0, 10)})` : ''}` });
  }
}

async function kmsKeys(ctx, region, envelope) {
  const keys = await pages(async next => {
    const r = await awsCall(ctx, region, 'kms', 'ListKeys', { Limit: 1000, ...(next ? { Marker: next } : {}) });
    return { items: r.Keys || [], next: r.Truncated ? r.NextMarker : null };
  }, 10);
  if (!keys.length) return;
  const aliases = await pages(async next => {
    const r = await awsCall(ctx, region, 'kms', 'ListAliases', { Limit: 100, ...(next ? { Marker: next } : {}) });
    return { items: r.Aliases || [], next: r.Truncated ? r.NextMarker : null };
  }, 20);
  const aliasOf = new Map();
  for (const a of aliases) if (a.TargetKeyId && !String(a.AliasName).startsWith('alias/aws/')) aliasOf.set(a.TargetKeyId, [...(aliasOf.get(a.TargetKeyId) || []), a.AliasName]);
  for (const k of keys.slice(0, 500)) {
    let m;
    try { m = (await awsCall(ctx, region, 'kms', 'DescribeKey', { KeyId: k.KeyId })).KeyMetadata || {}; }
    catch (err) { if (isOrgBlocked(err)) throw err; envelope.errors.push(explain(err)); if (isDenied(err) || isBadKey(err)) return; continue; }
    if (m.KeyManager !== 'CUSTOMER') continue;     // AWS managed keys are rotated by AWS every year
    let rotation = null;
    if (m.KeySpec === 'SYMMETRIC_DEFAULT' && m.KeyState === 'Enabled' && m.Origin !== 'EXTERNAL') {
      try { const r = await awsCall(ctx, region, 'kms', 'GetKeyRotationStatus', { KeyId: k.KeyId }); rotation = r.KeyRotationEnabled ? `automatic rotation on${r.RotationPeriodInDays ? ` (every ${r.RotationPeriodInDays} days)` : ''}` : 'automatic rotation off'; }
      catch (err) { if (!isDenied(err)) envelope.errors.push(explain(err)); }
    }
    const alias = (aliasOf.get(k.KeyId) || [])[0];
    envelope.secrets.push({ kind: 'aws-kms-key', storeType: 'aws-kms', name: str(alias ? alias.replace(/^alias\//, '') : m.KeyId, 300), store: `AWS KMS ${region}`,
      tenant: accountOf(m.Arn || k.KeyArn), vault: region, location: str(m.Arn || k.KeyArn, 400), valueType: str([m.KeySpec, m.KeyUsage, m.Origin === 'EXTERNAL' ? 'imported key material' : null].filter(Boolean).join(' '), 100),
      createdAt: isoFromEpoch(m.CreationDate), updatedAt: null, expiresAt: isoFromEpoch(m.ValidTo) || isoFromEpoch(m.DeletionDate),
      enabled: m.KeyState === 'Enabled', note: str([`state ${m.KeyState}`, rotation, m.Description ? `description: ${m.Description}` : null].filter(Boolean).join('; '), 300) });
  }
}

// One scan of every configured region. The envelope's certificates carry DER (public certificates only); secrets[]
// carries names, locations and dates only.
export async function collectAws({ env = process.env, now = () => new Date(), fetchImpl = fetch, sleep = defaultSleep, host = env.C360_HOST || 'c360-host' } = {}) {
  const envelope = { schema: ENVELOPE_SCHEMA, collector: AWS_COLLECTOR, host, collectedAt: now().toISOString(), certificates: [], keys: [], secrets: [], errors: [],
    aws: { regions: [], acm: [], pending: 0, blocked: [] } };
  const s = awsSettings(env);
  envelope.aws.regions = s.regions;
  if (s.mode === 'off') return envelope;
  if (s.mode !== 'key') { envelope.errors.push(...s.problems); return envelope; }
  const scrub = m => String(m).split(s.secretAccessKey).join('***');
  const ctx = { s, now, fetchImpl, sleep };
  for (const region of s.regions) {
    for (const fn of [acmCertificates, secretsManager, kmsKeys]) {
      try { await fn(ctx, region, envelope); }
      catch (err) {
        // Turned off by the account's organization (AWS Free plan): noted in aws.blocked, not an error.
        if (isOrgBlocked(err)) { const b = `${SERVICE_NAME[err.service] || err.service || fn.name} (${region})`; if (!envelope.aws.blocked.includes(b)) envelope.aws.blocked.push(b); continue; }
        envelope.errors.push(scrub(explain(err)));
        if (isBadKey(err)) { envelope.errors = envelope.errors.map(scrub); return envelope; }   // a wrong key fails every call the same way
      }
    }
  }
  envelope.errors = envelope.errors.map(scrub);
  return envelope;
}

// ---- CloudTrail event history (for the Detections page) ----
// Looks up the named events of the last `hours` hours. Regional names are looked up in every region; global ones
// (IAM, console sign-in) in us-east-1, where AWS records them. LookupEvents allows 2 calls a second per region.
export async function lookupCloudTrail({ env = process.env, now = () => new Date(), fetchImpl = fetch, sleep = defaultSleep, regional = [], global = [], hours = 24 } = {}) {
  const s = awsSettings(env);
  const out = { mode: s.mode, events: [], errors: [], denied: false, blocked: false, problems: s.problems };
  if (s.mode !== 'key') return out;
  const ctx = { s, now, fetchImpl, sleep };
  const end = now().getTime(), start = end - hours * 3600_000;
  const lookups = [...s.regions.flatMap(r => regional.map(n => [r, n])), ...global.map(n => ['us-east-1', n])];
  const seen = new Set();
  let first = true;
  for (const [region, eventName] of lookups) {
    let token;
    for (let page = 0; page < 6; page++) {
      if (!first) await sleep(550);
      first = false;
      let r;
      try {
        r = await awsCall(ctx, region, 'cloudtrail', 'LookupEvents', { LookupAttributes: [{ AttributeKey: 'EventName', AttributeValue: eventName }],
          StartTime: start / 1000, EndTime: end / 1000, MaxResults: 50, ...(token ? { NextToken: token } : {}) });
      } catch (err) {
        if (isOrgBlocked(err)) { out.blocked = true; return out; }
        if (isDenied(err)) { out.denied = true; out.errors.push(explain(err)); return out; }
        out.errors.push(String(explain(err)).split(s.secretAccessKey).join('***'));
        if (isBadKey(err)) return out;
        break;
      }
      for (const e of r.Events || []) {
        if (!e.EventId || seen.has(e.EventId)) continue;
        seen.add(e.EventId);
        let detail = {};
        try { detail = JSON.parse(e.CloudTrailEvent || '{}'); } catch { /* keep the summary fields */ }
        out.events.push({ id: str(e.EventId, 80), name: str(e.EventName, 100), source: str(e.EventSource, 100), region, at: isoFromEpoch(e.EventTime),
          username: str(e.Username, 200), accessKeyId: str(e.AccessKeyId, 40), detail });
      }
      token = r.NextToken;
      if (!token) break;
    }
  }
  return out;
}
