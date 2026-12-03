// DigiCert CertCentral collector: the certificates DigiCert issued to your account, read from the CertCentral
// Services API. Read-only: GET requests only. It never orders, reissues, revokes or cancels anything.
//
// Built from DigiCert's published API documentation; NOT yet tested against a live CertCentral account.
// Endpoints and where they are documented (dev.digicert.com, CertCentral APIs > Services API):
//   GET {base}/order/certificate?filters[status]=…&offset=…&limit=…     orders/list-orders (limit max 5000, page.total)
//   GET {base}/certificate/{certificate_id}/download/format/pem_nointermediate
//                                                                       certificates/download-certificate-by-format and
//                                                                       glossary "Certificate formats" (end-entity PEM only)
//   GET {base}/order/certificate/{order_id}                              orders/order-info (fallback: thumbprint, serial, dates)
//   Base URL: https://www.digicert.com/services/v2 (US), https://certcentral.digicert.eu/services/v2 (EU)  services-api
//   Auth: header X-DC-DEVKEY: <API key>                                  authentication
//   Rate limits: 1000 requests / 3 minutes, 100 / 5 seconds, HTTP 429 with errors[{code,message}]   services-api/rate-limits
//
// Settings (environment):
//   C360_DIGICERT_API_KEY_FILE   file holding the API key (Docker secret digicert_api_key). Empty = collector off.
//                                Use a key with the narrowest role CertCentral offers that can view orders.
//   C360_DIGICERT_REGION         us (default) or eu
//   C360_DIGICERT_MAX            most certificates to download per run (default 2000)
import { ENVELOPE_SCHEMA, readSecret, firstPemAsDer, clean, scrubber, paced, json, sleep } from './vendorca.mjs';

export const DIGICERT_COLLECTOR = 'digicert';
export const DIGICERT_BASES = { us: 'https://www.digicert.com/services/v2', eu: 'https://certcentral.digicert.eu/services/v2' };
// Order statuses read (glossary "Order status"). "issued" includes expired orders (list-orders, filters[status]).
export const DIGICERT_STATUSES = ['issued', 'revoked'];
const PAGE = 1000;

export function digicertSettings(env = process.env) {
  const problems = [];
  const apiKey = readSecret(env, 'C360_DIGICERT_API_KEY', problems);
  const region = String(env.C360_DIGICERT_REGION || 'us').trim().toLowerCase();
  if (!(region in DIGICERT_BASES)) problems.push(`C360_DIGICERT_REGION must be us or eu, not "${clean(region, 20)}"`);
  const max = Math.max(1, Math.min(20000, Number(env.C360_DIGICERT_MAX) || 2000));
  if (!apiKey) return { mode: problems.length ? 'incomplete' : 'off', problems };
  if (problems.length) return { mode: 'incomplete', problems };
  return { mode: 'on', apiKey, base: DIGICERT_BASES[region], region, max, problems };
}

const errorText = (status, body) => {
  const said = (json(body)?.errors || []).map(e => `${clean(e.code, 60) || ''} ${clean(e.message, 200) || ''}`.trim()).filter(Boolean).join('; ');
  const hint = status === 401 ? ' (API key refused: check digicert-api-key in the vault)' : status === 403 ? ' (the API key\'s role cannot view orders)' : status === 429 ? ' (rate limit; the next run continues)' : '';
  return `HTTP ${status}${said ? `: ${said}` : ''}${hint}`;
};

// Runs one read of the account and returns a c360 envelope. fetchImpl and wait are injectable for tests.
export async function collectDigicert({ env = process.env, now = () => new Date(), fetchImpl = fetch, wait = sleep,
  host = env.C360_HOST || 'c360-host', delayMs = 120, retryAfterMs = 30_000 } = {}) {
  const s = digicertSettings(env);
  const envelope = { schema: ENVELOPE_SCHEMA, collector: DIGICERT_COLLECTOR, host, collectedAt: now().toISOString(),
    certificates: [], keys: [], errors: [...s.problems], vendor: { name: 'DigiCert CertCentral', liveTested: false, orders: 0, skipped: 0 } };
  if (s.mode !== 'on') return envelope;
  const scrub = scrubber(s.apiKey);
  const headers = { 'X-DC-DEVKEY': s.apiKey, 'Content-Type': 'application/json', Accept: 'application/json' };
  const get = url => paced(fetchImpl, url, { headers }, { delayMs, retryAfterMs, wait });
  try {
    const orders = [];
    for (const status of DIGICERT_STATUSES) {
      for (let offset = 0, pages = 0; pages < 50; pages++) {
        const url = `${s.base}/order/certificate?filters%5Bstatus%5D=${status}&sort=-date_created&offset=${offset}&limit=${PAGE}`;
        const { res, text } = await get(url);
        if (!res.ok) throw new Error(`list orders (${status}): ${errorText(res.status, text)}`);
        const body = json(text) || {};
        const list = Array.isArray(body.orders) ? body.orders : [];
        orders.push(...list.map(o => ({ ...o, _status: status })));
        offset += list.length;
        const total = Number(body.page?.total);
        if (!list.length || list.length < PAGE || (Number.isFinite(total) && total > 0 && offset >= total)) break;
      }
    }
    envelope.vendor.orders = orders.length;
    const seen = new Set();
    for (const o of orders) {
      const certId = o?.certificate?.id;
      if (certId === null || certId === undefined || !(Number(certId) > 0) || !Number.isInteger(Number(certId)) || seen.has(String(certId))) { envelope.vendor.skipped++; continue; }
      seen.add(String(certId));
      if (envelope.certificates.length >= s.max) { envelope.errors.push(`stopped at C360_DIGICERT_MAX (${s.max}) certificates; the remaining orders were not read`); break; }
      const location = `DigiCert CertCentral order ${clean(o.id, 20)}`;
      const status = o._status === 'revoked' || o.status === 'revoked' ? 'Revoked' : null;
      const target = clean(o.product?.name, 120);
      const dl = await get(`${s.base}/certificate/${encodeURIComponent(certId)}/download/format/pem_nointermediate`);
      const der = dl.res.ok ? firstPemAsDer(dl.text) : null;
      if (der) { envelope.certificates.push({ der, location, status, target }); continue; }
      // Fallback: order info gives the SHA-1 thumbprint, serial and dates of the primary certificate.
      const info = await get(`${s.base}/order/certificate/${encodeURIComponent(o.id)}`);
      const c = info.res.ok ? json(info.text)?.certificate : null;
      if (c && /^[0-9A-Fa-f]{40}$/.test(String(c.thumbprint || '')) && c.valid_till) {
        envelope.certificates.push({ location, status, target, parsed: {
          sha1: c.thumbprint, serial: c.serial_number || null, commonName: clean(c.common_name), dnsNames: Array.isArray(c.dns_names) ? c.dns_names.map(d => clean(d, 255)).filter(Boolean) : [],
          notBefore: c.valid_from || null, notAfter: c.valid_till, issuerCommonName: clean(c.ca_cert?.name), signatureHash: clean(c.signature_hash, 20) } });
      } else {
        envelope.errors.push(`order ${clean(o.id, 20)}: certificate download ${dl.res.ok ? 'had no PEM' : errorText(dl.res.status, dl.text)}, order info ${info.res.ok ? 'had no thumbprint' : errorText(info.res.status, info.text)}`);
      }
      if (envelope.errors.length > 25) { envelope.errors.push('too many failures; stopped'); break; }
    }
  } catch (err) {
    envelope.errors.push(`DigiCert: ${scrub(err?.message || err).slice(0, 500)}`);
  }
  envelope.errors = envelope.errors.map(scrub);
  return envelope;
}
