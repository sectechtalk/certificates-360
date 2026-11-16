// Closed-loop renewal, CSR relay. c360 never creates a private key and never talks to a CA:
//   1. Someone presses Renew on a certificate. c360 records a renewal and a one-time token for the target computer.
//   2. On the target computer, tools/Request-C360Renewal.ps1 makes a new key in that computer's TPM, builds a CSR and
//      sends it here with the token. c360 checks the CSR's signature and that the name matches.
//   3. A person submits the CSR to the CA (the page shows the exact command; AD CS certreq or Let's Encrypt). The
//      issued certificate lands next to the CSR in data/csr/renewals/<id>.cer (or <id>.prod.cer / <id>.staging.cer).
//   4. The script on the target fetches it, installs it with certreq -accept and reports the thumbprint.
//   5. c360 writes a 'renewal' envelope for the target, so the new certificate appears in the inventory on that
//      computer with its TPM key, and the old certificate shows "Replaced".
// The token is stored only as a SHA-256 hash and is useless once the renewal is installed.
import { randomBytes, createHash, timingSafeEqual, X509Certificate } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { csrInfo } from './pkix.mjs';

export const RENEWAL_STAGES = ['Waiting for CSR', 'Waiting for issuance', 'Issued', 'Installed', 'Cancelled'];
const ID = /^[0-9a-f]{16}$/;
const sha256 = b => createHash('sha256').update(b).digest('hex');
const pem = (der, label) => `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
// Computer names: letters, digits and hyphen (NetBIOS/DNS label), no paths, no spaces.
export const validTarget = t => /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(String(t || ''));

export function createRenewalStore(csrDir, { inboxDir, now = () => new Date() } = {}) {
  const dir = path.join(csrDir, 'renewals');
  const file = (id, ext) => path.join(dir, `${id}${ext}`);
  const load = id => (ID.test(id) && existsSync(file(id, '.json')) ? JSON.parse(readFileSync(file(id, '.json'), 'utf8')) : null);
  const save = r => { mkdirSync(dir, { recursive: true }); writeFileSync(file(r.id, '.json'), JSON.stringify(r, null, 1)); return r; };
  // token: the one-time renewal token (string), or { agent: 'COMPUTER' } for a renewal agent the caller has already
  // checked is Trusted (server/agents.mjs). An agent only ever opens renewals for its own computer.
  const tokenOk = (r, token) => {
    if (!r || r.cancelled) return false;
    if (token && typeof token === 'object') return typeof token.agent === 'string' && token.agent.toUpperCase() === String(r.target).toUpperCase();
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return false;
    return timingSafeEqual(Buffer.from(sha256(token)), Buffer.from(r.tokenSha256));
  };

  // The issued certificate, if a person has put it next to the CSR. Must carry the CSR's public key.
  function issued(r) {
    if (!r.csr) return null;
    for (const ext of ['.cer', '.prod.cer', '.staging.cer']) {
      if (!existsSync(file(r.id, ext))) continue;
      try {
        const raw = readFileSync(file(r.id, ext));
        const x = new X509Certificate(raw);
        const spki = sha256(x.publicKey.export({ type: 'spki', format: 'der' }));
        if (spki !== r.csr.spkiSha256) return { error: `${r.id}${ext} does not carry the CSR's public key (wrong file?)` };
        return { x, der: x.raw, file: `${r.id}${ext}`, thumbprint: x.fingerprint.replace(/:/g, '').toLowerCase(), notAfter: new Date(x.validTo).toISOString(), issuer: x.issuer };
      } catch (err) { return { error: `${r.id}${ext}: ${err.message}` }; }
    }
    return null;
  }

  function view(r) {
    const iss = issued(r);
    const stage = r.cancelled ? RENEWAL_STAGES[4] : r.installed ? RENEWAL_STAGES[3] : iss && !iss.error ? RENEWAL_STAGES[2] : r.csr ? RENEWAL_STAGES[1] : RENEWAL_STAGES[0];
    const { tokenSha256, ...rest } = r;
    return { ...rest, stage, issued: iss && !iss.error ? { file: iss.file, thumbprint: iss.thumbprint, notAfter: iss.notAfter, issuer: iss.issuer } : null, problem: iss?.error || null };
  }

  // One 'renewal' envelope per target computer with every certificate installed through c360 and its TPM key.
  function writeEnvelope(target) {
    if (!inboxDir) return;
    const mine = list().filter(r => r.stage === 'Installed' && r.target.toUpperCase() === target.toUpperCase());
    const certificates = [], keys = [];
    for (const v of mine) {
      const iss = issued(load(v.id));
      if (!iss || iss.error) continue;
      certificates.push({ der: iss.der.toString('base64'), location: `${v.installed.store} (installed by c360 renewal ${v.id})` });
      keys.push({ label: `c360 renewal ${v.id}`, store: `tpm:${target}`, protection: v.installed.provider === 'Microsoft Platform Crypto Provider' ? 'tpm' : 'software',
        extractable: false, spkiSha256: v.csr.spkiSha256, attributes: { provider: v.installed.provider } });
    }
    mkdirSync(inboxDir, { recursive: true });
    writeFileSync(path.join(inboxDir, `renewal-${target.toUpperCase()}.json`), JSON.stringify({ schema: 'c360.envelope/1', collector: 'renewal',
      host: target.toUpperCase(), collectedAt: now().toISOString(), certificates, keys, errors: [] }));
  }

  function list() {
    let names = [];
    try { names = readdirSync(dir).filter(n => /^[0-9a-f]{16}\.json$/.test(n)); } catch { names = []; }
    return names.map(n => view(load(n.slice(0, 16)))).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  return {
    dir, list,
    get: id => { const r = load(id); return r ? view(r) : null; },
    // cert: an inventory certificate (the one to renew). Returns the renewal and the token (shown once).
    create(cert, { target, keyStore = 'machine' }) {
      if (!validTarget(target)) throw Object.assign(new Error('target must be a computer name (letters, digits, hyphen)'), { status: 400 });
      if (!['machine', 'user'].includes(keyStore)) throw Object.assign(new Error('keyStore must be machine or user'), { status: 400 });
      const token = randomBytes(32).toString('hex'), id = randomBytes(8).toString('hex');
      const r = save({ id, tokenSha256: sha256(token), createdAt: now().toISOString(), target, keyStore,
        renews: { certificateId: cert.id, commonName: cert.commonName || null, dnsNames: cert.dnsNames || [], subject: cert.subject || null,
          issuer: cert.issuerCommonName || cert.issuer || null, provider: cert.provider || null, notAfter: cert.notAfter || null, keyAlgorithm: cert.keyAlgorithm || null },
        csr: null, installed: null });
      return { renewal: view(r), token };
    },
    // What the target script needs to build its CSR (token required).
    request(id, token) {
      const r = load(id);
      if (!tokenOk(r, token)) return null;
      return { id, target: r.target, keyStore: r.keyStore, commonName: r.renews.commonName, dnsNames: r.renews.dnsNames,
        keyAlgorithm: /^EC/i.test(r.renews.keyAlgorithm || '') ? 'EC P-256' : 'RSA 2048' };
    },
    acceptCsr(id, token, text) {
      const r = load(id);
      if (!tokenOk(r, token)) throw Object.assign(new Error('unknown renewal or wrong token'), { status: 403 });
      if (r.installed) throw Object.assign(new Error('this renewal is already installed'), { status: 409 });
      // One CSR per renewal: a leaked token must not be able to swap in someone else's key after the real one arrived.
      if (r.csr) throw Object.assign(new Error('this renewal already has its CSR; to start over, cancel it and press Renew again'), { status: 409 });
      // Windows PowerShell 5.1's ConvertTo-Json turns a string from Get-Content into { value: "...", PSPath: ... }.
      if (text && typeof text === 'object' && typeof text.value === 'string') text = text.value;
      if (typeof text !== 'string' || !/-----BEGIN [A-Z ]*CERTIFICATE REQUEST-----/.test(text)) {
        throw Object.assign(new Error('not a valid CSR: expected PEM text with a BEGIN ... CERTIFICATE REQUEST header'), { status: 400 });
      }
      let c;
      try { c = csrInfo(text); } catch (err) { throw Object.assign(new Error(`not a valid CSR: ${err.message}`), { status: 400 }); }
      if (!c.signatureOk) throw Object.assign(new Error('CSR signature does not verify'), { status: 400 });
      const want = (r.renews.commonName || '').toLowerCase();
      if (want && (c.commonName || '').toLowerCase() !== want) throw Object.assign(new Error(`CSR common name "${c.commonName}" is not "${r.renews.commonName}"`), { status: 400 });
      mkdirSync(dir, { recursive: true });
      writeFileSync(file(id, '.csr'), pem(c.der, 'CERTIFICATE REQUEST'));
      r.csr = { receivedAt: now().toISOString(), commonName: c.commonName, dnsNames: c.dnsNames, keyAlgorithm: c.keyAlgorithm, spkiSha256: c.spkiSha256, file: `${id}.csr` };
      return view(save(r));
    },
    // Renewals a trusted agent on `computer` still has work for (CSR to make, or certificate to install).
    forAgent(computer) {
      const c = String(computer || '').toUpperCase();
      return list().filter(r => r.target.toUpperCase() === c && ['Waiting for CSR', 'Waiting for issuance', 'Issued'].includes(r.stage))
        .map(r => ({ id: r.id, stage: r.stage, keyStore: r.keyStore, commonName: r.renews.commonName }));
    },
    // Who last pushed this renewal to its computer (tools/Invoke-C360Defender.ps1 after a Live Response run). Last 5 kept.
    noteDispatch(id, body = {}) {
      const r = load(id);
      if (!r) throw Object.assign(new Error('unknown renewal'), { status: 404 });
      const clean = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
      const d = { at: now().toISOString(), via: clean(body.via, 30) || 'defender', status: clean(body.status, 40) || 'sent', action: clean(body.action, 80) || null, detail: clean(body.detail, 300) || null };
      r.dispatch = [...(r.dispatch || []), d].slice(-5);
      return view(save(r));
    },
    // Cancel from the dashboard (for example when a token was exposed): the token stops working at once.
    cancel(id) {
      const r = load(id);
      if (!r) throw Object.assign(new Error('unknown renewal'), { status: 404 });
      if (r.installed) throw Object.assign(new Error('already installed; nothing to cancel'), { status: 409 });
      if (!r.cancelled) { r.cancelled = { at: now().toISOString() }; save(r); }
      return view(r);
    },
    // The issued certificate itself, as an X509Certificate (token required), for building its CA chain.
    issuedCert(id, token) {
      const r = load(id);
      if (!tokenOk(r, token)) return null;
      const iss = issued(r);
      return iss && !iss.error ? iss.x : undefined;
    },
    // CA certificates saved next to the issued one by Submit-C360Renewal.ps1 (<id>.chain.pem), as DER base64.
    chainDers(id) {
      if (!ID.test(id) || !existsSync(file(id, '.chain.pem'))) return [];
      return [...readFileSync(file(id, '.chain.pem'), 'utf8').matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map(m => m[1].replace(/\s+/g, ''));
    },
    certificatePem(id, token) {
      const r = load(id);
      if (!tokenOk(r, token)) return null;
      const iss = issued(r);
      return iss && !iss.error ? pem(iss.der, 'CERTIFICATE') : '';
    },
    markInstalled(id, token, body = {}) {
      const r = load(id);
      if (!tokenOk(r, token)) throw Object.assign(new Error('unknown renewal or wrong token'), { status: 403 });
      const iss = issued(r);
      if (!iss || iss.error) throw Object.assign(new Error('no issued certificate for this renewal yet'), { status: 409 });
      if (String(body.thumbprint || '').toLowerCase() !== iss.thumbprint) {
        throw Object.assign(new Error('reported thumbprint is not the issued certificate'), { status: 400 });
      }
      // The script reports the computer it ran on; the inventory would otherwise put the new certificate on the wrong one.
      if (body.computer && String(body.computer).toUpperCase() !== r.target.toUpperCase()) {
        throw Object.assign(new Error(`this renewal is for ${r.target}, but it was installed on ${body.computer}`), { status: 400 });
      }
      const clean = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);
      r.installed = { at: now().toISOString(), thumbprint: String(body.thumbprint).toLowerCase(), store: clean(body.store, 100) || 'Cert:\\LocalMachine\\My',
        provider: clean(body.provider, 100) || 'unknown', hasPrivateKey: body.hasPrivateKey === true };
      save(r);
      writeEnvelope(r.target);
      return view(r);
    }
  };
}

// The commands a person runs to get the CSR signed (c360 itself never contacts a CA).
// renewalConfig: optional renewal.adcs { config: "host\\CA name", user: "DOMAIN\\admin", template: "WebServer" } from the container config.
export function submitCommands(r, renewalConfig = {}, hostRepo = '.') {
  if (!r.csr) return [];
  const a = renewalConfig.adcs || {};
  const opt = `${a.config ? ` -CaConfig "${a.config}"` : ''}${a.user ? ` -User ${a.user}` : ''}${a.template ? ` -Template ${a.template}` : ''}`;
  return [
    // Lab host: submits inside the CA VM with the vault login. Elsewhere: runas /netonly (host not in the CA's domain).
    { provider: 'AD CS', ready: true, cmd: `pwsh -File ${hostRepo}\\tools\\Submit-C360Renewal.ps1 -Id ${r.id}${opt}` },
    { provider: "Let's Encrypt (staging; add -Production for a real one)", ready: true,
      cmd: `docker exec -it c360 pwsh /app/tools/New-C360LetsEncryptCert.ps1 -CsrPath /data/csr/renewals/${r.id}.csr` }
  ];
}

// Defender Live Response commands for the Docker host (tools/Invoke-C360Defender.ps1, run as the person, never by c360).
export function defenderCommands(r, hostRepo = '.') {
  const tool = `pwsh -File ${hostRepo}\\tools\\Invoke-C360Defender.ps1`;
  return { runNow: `${tool} -RunNow -Computer ${r.target}`, install: `${tool} -Install -Computer ${r.target}` };
}

// The CA certificates above a leaf, from the inventory's CA certificates (DER base64), leaf's issuer first, root last.
// The target computer uses it to tell the person which lab CAs it does not trust yet (and to add them if asked).
export function caChain(leaf, caDers = []) {
  const cas = [];
  for (const d of caDers) { try { cas.push(new X509Certificate(Buffer.from(d, 'base64'))); } catch { /* skip unreadable */ } }
  const out = [];
  let cur = leaf;
  for (let i = 0; i < 6; i++) {
    const up = cas.find(c => cur.checkIssued(c) && (() => { try { return cur.verify(c.publicKey); } catch { return false; } })());
    if (!up || out.some(o => o.fingerprint256 === up.fingerprint256)) break;
    out.push(up);
    if (up.checkIssued(up)) break;   // self-signed: the root
    cur = up;
  }
  return out.map(c => ({ subject: c.subject.replace(/\n/g, ', '), thumbprint: c.fingerprint.replace(/:/g, ''), root: c.checkIssued(c),
    pem: pem(c.raw, 'CERTIFICATE') }));
}
