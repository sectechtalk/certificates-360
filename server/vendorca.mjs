// Shared pieces of the commercial CA collectors (digicert.mjs, sectigo.mjs): reading a Docker secret file, turning a
// PEM download into base64 DER for the envelope, pacing requests, and keeping secrets out of every message.
// Read-only: the collectors that use this only send GET requests (plus Sectigo's OAuth token POST).
import { readFileSync } from 'node:fs';

export const ENVELOPE_SCHEMA = 'c360.envelope/1';   // same as model.mjs (not imported: model.mjs imports these files)

// A secret from an environment variable or, preferred, a file (Docker secret). Missing file = empty, not an error.
export function readSecret(env, name, problems) {
  let v = String(env[name] || '');
  if (!v && env[`${name}_FILE`]) {
    try { v = readFileSync(env[`${name}_FILE`], 'utf8'); }
    catch (err) { if (err.code !== 'ENOENT') problems.push(`can't read ${name}_FILE (${err.code || 'error'})`); }
  }
  return v.trim();
}

// The FIRST certificate of a PEM text (a download that includes the chain starts with the end-entity certificate).
const PEM = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/;
export function firstPemAsDer(text) {
  const m = PEM.exec(String(text || ''));
  if (!m) return null;
  const b64 = m[1].replace(/\s+/g, '');
  return b64.length > 100 ? b64 : null;
}

export const clean = (v, n = 300) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);

// Replaces every secret in a message with ***.
export function scrubber(...secrets) {
  const list = secrets.filter(s => s && String(s).length >= 4).map(String);
  return m => list.reduce((acc, s) => acc.split(s).join('***'), String(m ?? ''));
}

export const sleep = ms => new Promise(r => setTimeout(r, ms));

// One GET with pacing and a single wait-and-retry on HTTP 429. Returns { res, text }.
export async function paced(fetchImpl, url, init, { delayMs, retryAfterMs, wait = sleep }) {
  if (delayMs) await wait(delayMs);
  let res = await fetchImpl(url, init);
  if (res.status === 429) { await wait(retryAfterMs); res = await fetchImpl(url, init); }
  const text = await res.text().catch(() => '');
  return { res, text };
}

export function json(text) { try { return JSON.parse(text); } catch { return null; } }
