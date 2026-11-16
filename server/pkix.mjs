// Minimal DER/X.509 helpers for the test pages: certificate extensions (AKI, SKI, CDP, AIA), CRL parsing, OCSP
// request/response, and signature checks. Node's X509Certificate doesn't expose CDP, AKI or CRLs, and c360 keeps
// zero extra dependencies, so this reads just the fields the tests need.
import { X509Certificate, createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

// ---- DER reader ----
export function readTlv(buf, off = 0) {
  const tag = buf[off];
  let len = buf[off + 1], p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('unsupported DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    p += n;
  }
  if (p + len > buf.length) throw new Error('DER length runs past the end');
  return { tag, start: off, contentStart: p, end: p + len, constructed: Boolean(tag & 0x20) };
}
export const content = (buf, n) => buf.subarray(n.contentStart, n.end);
export const whole = (buf, n) => buf.subarray(n.start, n.end);
export function children(buf, n) {
  const out = [];
  for (let p = n.contentStart; p < n.end;) { const c = readTlv(buf, p); out.push(c); p = c.end; }
  return out;
}
export function oid(bytes) {
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) { v = v * 128 + (bytes[i] & 0x7f); if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; } }
  return parts.join('.');
}
export function derTime(buf, n) {
  const s = content(buf, n).toString('latin1');
  const m = n.tag === 0x17 ? s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/) : s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/);
  if (!m) return null;
  let year = Number(m[1]);
  if (n.tag === 0x17) year += year < 50 ? 2000 : 1900;
  return new Date(Date.UTC(year, m[2] - 1, m[3], m[4], m[5], m[6] || 0)).toISOString();
}
// Every URI GeneralName ([6] IA5String, tag 0x86) anywhere under a node.
function uris(buf, n, out = []) {
  if (n.tag === 0x86) out.push(content(buf, n).toString('latin1'));
  else if (n.constructed) for (const c of children(buf, n)) uris(buf, c, out);
  return out;
}

// ---- DER writer (only what an OCSP request needs) ----
function lenBytes(n) {
  if (n < 0x80) return Buffer.from([n]);
  const b = []; for (let v = n; v > 0; v = Math.floor(v / 256)) b.unshift(v & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, ...parts) => { const c = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag]), lenBytes(c.length), c]); };
const OID_SHA1 = Buffer.from('06052b0e03021a', 'hex');

const SIG_HASH = {
  '1.2.840.113549.1.1.5': 'sha1', '1.2.840.113549.1.1.11': 'sha256', '1.2.840.113549.1.1.12': 'sha384', '1.2.840.113549.1.1.13': 'sha512',
  '1.2.840.10045.4.1': 'sha1', '1.2.840.10045.4.3.2': 'sha256', '1.2.840.10045.4.3.3': 'sha384', '1.2.840.10045.4.3.4': 'sha512',
  '1.3.101.112': null
};
// SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING } -> is it signed by publicKey? (certificates, CRLs, OCSP responses)
function signedBy(buf, outer, publicKey) {
  const [tbs, alg, sig] = children(buf, outer);
  const algOid = oid(content(buf, children(buf, alg)[0]));
  if (!(algOid in SIG_HASH)) return { ok: null, why: `signature algorithm ${algOid} not checked` };
  try { return { ok: cryptoVerify(SIG_HASH[algOid], whole(buf, tbs), publicKey, content(buf, sig).subarray(1)) }; }
  catch (err) { return { ok: false, why: err.message }; }
}

// ---- Certificates ----
export function toDer(input) {
  if (Buffer.isBuffer(input)) {
    const s = input.toString('latin1');
    if (s.includes('-----BEGIN')) return toDer(s);
    return input;
  }
  const s = String(input);
  const pem = s.match(/-----BEGIN [^-]+-----([\s\S]+?)-----END/);
  return Buffer.from((pem ? pem[1] : s).replace(/\s+/g, ''), 'base64');
}

export function certInfo(input) {
  const der = toDer(input);
  const x = new X509Certificate(der);
  const root = readTlv(der);
  const tbs = children(der, root)[0];
  const f = children(der, tbs);
  let i = f[0].tag === 0xa0 ? 1 : 0;
  const serialNode = f[i]; i += 2;          // serialNumber, signature
  const issuerNode = f[i]; i += 2;          // issuer, validity
  const subjectNode = f[i++];
  const spkiNode = f[i++];
  const info = {
    x, der, subjectDer: whole(der, subjectNode), issuerDer: whole(der, issuerNode),
    serialBytes: content(der, serialNode), serial: x.serialNumber.toLowerCase(),
    subjectKeyBits: content(der, children(der, spkiNode)[1]).subarray(1),
    aki: null, ski: null, cdp: [], ocsp: [], caIssuers: [], isCA: x.ca, selfIssued: x.subject === x.issuer,
    extensionsSeen: []
  };
  const extWrap = f.slice(i).find(n => n.tag === 0xa3);
  if (!extWrap) return info;
  for (const ext of children(der, children(der, extWrap)[0])) {
    const parts = children(der, ext);
    const id = oid(content(der, parts[0]));
    const val = content(der, parts[parts.length - 1]);
    info.extensionsSeen.push(id);
    const v = readTlv(val);
    if (id === '2.5.29.35') { const k = children(val, v).find(n => n.tag === 0x80); if (k) info.aki = content(val, k); }
    else if (id === '2.5.29.14') info.ski = content(val, v);
    else if (id === '2.5.29.31') info.cdp = uris(val, v);
    else if (id === '1.3.6.1.5.5.7.1.1') {
      for (const ad of children(val, v)) {
        const [m, name] = children(val, ad);
        const method = oid(content(val, m)), u = uris(val, name);
        if (method === '1.3.6.1.5.5.7.48.1') info.ocsp.push(...u); else if (method === '1.3.6.1.5.5.7.48.2') info.caIssuers.push(...u);
      }
    }
  }
  return info;
}

// Did `issuer` sign `cert`? (Both certInfo results.)
export function issuedBy(cert, issuer) {
  try { return cert.x.checkIssued(issuer.x) && cert.x.verify(issuer.x.publicKey); } catch { return false; }
}

// ---- CRLs ----
export function parseCrl(input, issuerPublicKey = null) {
  const der = toDer(input);
  const root = readTlv(der);
  const tbs = children(der, root)[0];
  const f = children(der, tbs);
  let i = f[0].tag === 0x02 ? 1 : 0;      // version
  i++;                                     // signature algorithm
  const issuerDer = whole(der, f[i++]);
  const thisUpdate = derTime(der, f[i++]);
  let nextUpdate = null;
  if (f[i] && (f[i].tag === 0x17 || f[i].tag === 0x18)) nextUpdate = derTime(der, f[i++]);
  const revoked = [];
  if (f[i] && f[i].tag === 0x30) {
    for (const r of children(der, f[i++])) {
      const [serial, date] = children(der, r);
      revoked.push({ serial: content(der, serial).toString('hex').replace(/^(00)+(?=.)/, ''), date: derTime(der, date) });
    }
  }
  let crlNumber = null, delta = false, freshest = [];
  const extWrap = f.slice(i).find(n => n.tag === 0xa0);
  if (extWrap) {
    for (const ext of children(der, children(der, extWrap)[0])) {
      const parts = children(der, ext);
      const id = oid(content(der, parts[0]));
      const val = content(der, parts[parts.length - 1]);
      if (id === '2.5.29.20') crlNumber = content(val, readTlv(val)).toString('hex').replace(/^(00)+(?=.)/, '');
      else if (id === '2.5.29.27') delta = true;
      else if (id === '2.5.29.46') freshest = uris(val, readTlv(val));
    }
  }
  const sig = issuerPublicKey ? signedBy(der, root, issuerPublicKey) : { ok: null, why: 'issuer not known' };
  return { issuerDer, thisUpdate, nextUpdate, revoked, crlNumber, delta, freshest, signatureOk: sig.ok, signatureNote: sig.why || null, size: der.length };
}

// ---- OCSP ----
export function ocspRequest(cert, issuer) {
  const certId = tlv(0x30,
    tlv(0x30, OID_SHA1, Buffer.from([0x05, 0x00])),
    tlv(0x04, createHash('sha1').update(cert.issuerDer).digest()),
    tlv(0x04, createHash('sha1').update(issuer.subjectKeyBits).digest()),
    tlv(0x02, cert.serialBytes));
  return tlv(0x30, tlv(0x30, tlv(0x30, tlv(0x30, certId))));
}
const OCSP_STATUS = ['successful', 'malformedRequest', 'internalError', 'tryLater', '(unused)', 'sigRequired', 'unauthorized'];
export function parseOcspResponse(input, issuerPublicKey = null) {
  const der = Buffer.from(input);
  const root = readTlv(der);
  const [statusNode, bytesWrap] = children(der, root);
  const responseStatus = OCSP_STATUS[content(der, statusNode)[0]] || 'unknown';
  if (responseStatus !== 'successful' || !bytesWrap) return { responseStatus };
  const rb = children(der, bytesWrap)[0];
  const basic = content(der, children(der, rb)[1]);
  const bRoot = readTlv(basic);
  const tbs = children(basic, bRoot)[0];
  const t = children(basic, tbs);
  let j = t[0].tag === 0xa0 ? 1 : 0;
  j++;                                                  // responderID
  const producedAt = derTime(basic, t[j++]);
  const single = children(basic, children(basic, t[j])[0]);
  const st = single[1];
  const certStatus = st.tag === 0x80 ? 'good' : st.tag === 0xa1 ? 'revoked' : st.tag === 0x82 ? 'unknown' : `tag ${st.tag}`;
  const revokedAt = st.tag === 0xa1 ? derTime(basic, children(basic, st)[0]) : null;
  const thisUpdate = derTime(basic, single[2]);
  const nu = single.slice(3).find(n => n.tag === 0xa0);
  const nextUpdate = nu ? derTime(basic, children(basic, nu)[0]) : null;
  // The responder may be the CA itself or a delegated OCSP signing certificate; only the first case is checked here.
  const sig = issuerPublicKey ? signedBy(basic, bRoot, issuerPublicKey) : { ok: null };
  return { responseStatus, producedAt, certStatus, revokedAt, thisUpdate, nextUpdate, signedByIssuer: sig.ok };
}

// ACME Renewal Information (RFC 9773) certificate identifier: base64url(AKI keyIdentifier) "." base64url(serial).
export function ariCertId(cert) {
  if (!cert.aki) return null;
  return `${cert.aki.toString('base64url')}.${cert.serialBytes.toString('base64url')}`;
}

// Hash of the issuer's signature on a certificate ('sha1', 'sha256', ...), or null when the algorithm is not listed.
export function signatureHashOf(input) {
  try {
    const der = toDer(input);
    const alg = children(der, readTlv(der))[1];
    const algOid = oid(content(der, children(der, alg)[0]));
    return SIG_HASH[algOid] ?? (algOid === '1.3.101.112' ? 'ed25519' : null);
  } catch { return null; }
}

// ---- Certificate signing requests (PKCS#10) ----
// Parses a CSR and checks its self-signature (proof the requester holds the private key). Returns the subject CN,
// DNS names from an extensionRequest, the public key hash (same as spkiSha256 on certificates) and the key type.
export function csrInfo(input) {
  const der = toDer(input);
  const root = readTlv(der);
  if (root.end !== der.length) throw new Error('not a single DER object');
  const [info, alg, sig] = children(der, root);
  const [, subjectNode, spkiNode, attrs] = children(der, info);
  const spki = whole(der, spkiNode);
  const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const algOid = oid(content(der, children(der, alg)[0]));
  if (!SIG_HASH[algOid]) throw new Error(`CSR signature algorithm ${algOid} not supported`);
  const signatureOk = cryptoVerify(SIG_HASH[algOid], whole(der, info), publicKey, content(der, sig).subarray(1));
  let commonName = null;
  for (const rdn of children(der, subjectNode)) for (const atv of children(der, rdn)) {
    const [t, v] = children(der, atv);
    if (oid(content(der, t)) === '2.5.4.3') commonName = content(der, v).toString(v.tag === 0x1e ? 'utf16le' : 'utf8');
  }
  const dnsNames = [];
  if (attrs && attrs.tag === 0xa0) for (const a of children(der, attrs)) {
    const [t, set] = children(der, a);
    if (oid(content(der, t)) !== '1.2.840.113549.1.9.14') continue;          // extensionRequest
    for (const ext of children(der, children(der, set)[0])) {
      const parts = children(der, ext);
      if (oid(content(der, parts[0])) !== '2.5.29.17') continue;             // subjectAltName
      const val = content(der, parts[parts.length - 1]);
      for (const gn of children(val, readTlv(val))) if (gn.tag === 0x82) dnsNames.push(content(val, gn).toString('latin1'));
    }
  }
  const d = publicKey.asymmetricKeyDetails || {};
  const keyAlgorithm = publicKey.asymmetricKeyType === 'rsa' ? `RSA ${d.modulusLength}` : publicKey.asymmetricKeyType === 'ec' ? `EC ${d.namedCurve}` : publicKey.asymmetricKeyType;
  return { der, signatureOk, commonName, dnsNames, keyAlgorithm, spkiSha256: createHash('sha256').update(spki).digest('hex') };
}
