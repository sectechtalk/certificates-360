// TLS capability probe: which protocol versions, cipher suites and key exchange groups (including post-quantum ML-KEM
// hybrids) a TLS server accepts. Read-only, like the TLS sweep: it sends TLS ClientHellos and reads the server's first
// answer (ServerHello, HelloRetryRequest or an alert), then closes the connection. No handshake is completed, no key is
// made, nothing is sent after the ClientHello.
//
// How each question is asked, one ClientHello per item:
//   - TLS 1.0 / 1.1 / 1.2: a ClientHello for that version only; a ServerHello with that version = supported.
//   - TLS 1.3 groups: supported_groups holds ONE group and key_share is empty. A server that supports the group must
//     answer with a HelloRetryRequest naming it (RFC 8446 4.1.4); one that does not sends handshake_failure. That is how
//     ML-KEM groups are tested without making an ML-KEM key.
//   - TLS 1.3 cipher suites: one suite per ClientHello (groups: the common classical ones, empty key_share).
//   - TLS 1.2 cipher suites: one suite per ClientHello.
import net from 'node:net';
import { randomBytes } from 'node:crypto';

export const VERSIONS = { 'TLS 1.0': 0x0301, 'TLS 1.1': 0x0302, 'TLS 1.2': 0x0303, 'TLS 1.3': 0x0304 };

// TLS named groups (IANA "TLS Supported Groups"). pq: post-quantum or hybrid; cnsa2: meets CNSA 2.0 (ML-KEM-1024);
// cnsa1: meets CNSA 1.0 (P-384, ffdhe >= 3072).
export const GROUPS = [
  { id: 0x0202, name: 'MLKEM1024', pq: true, cnsa2: true, note: 'ML-KEM-1024 alone (CNSA 2.0 parameter set)' },
  { id: 0x11ed, name: 'SecP384r1MLKEM1024', pq: true, cnsa2: true, note: 'hybrid P-384 + ML-KEM-1024 (RFC 10024)' },
  { id: 0x11ec, name: 'X25519MLKEM768', pq: true, note: 'hybrid X25519 + ML-KEM-768 (RFC 10024): the commercial default, not the CNSA 2.0 parameter set' },
  { id: 0x11eb, name: 'SecP256r1MLKEM768', pq: true, note: 'hybrid P-256 + ML-KEM-768 (RFC 10024)' },
  { id: 0x0201, name: 'MLKEM768', pq: true, note: 'ML-KEM-768 alone' },
  { id: 0x6399, name: 'X25519Kyber768Draft00', pq: true, obsolete: true, note: 'pre-standard Kyber draft: replace with X25519MLKEM768 or better' },
  { id: 0x0018, name: 'secp384r1', cnsa1: true, note: 'P-384 (CNSA 1.0)' },
  { id: 0x0019, name: 'secp521r1', cnsa1: true, note: 'P-521 (allowed by NSA for ECDH)' },
  { id: 0x0017, name: 'secp256r1', note: 'P-256: not CNSA' },
  { id: 0x001d, name: 'x25519', note: 'X25519: not CNSA' },
  { id: 0x001e, name: 'x448', note: 'X448: not CNSA' },
  { id: 0x0101, name: 'ffdhe3072', cnsa1: true, note: 'finite-field DH 3072 (CNSA 1.0 minimum)' },
  { id: 0x0102, name: 'ffdhe4096', cnsa1: true, note: 'finite-field DH 4096' },
  { id: 0x0100, name: 'ffdhe2048', weak: true, note: 'finite-field DH 2048: below the CNSA 1.0 minimum' }
];
const CLASSIC_GROUPS = [0x001d, 0x0017, 0x0018, 0x0019];

// cnsa1: AES-256-GCM with SHA-384 and ephemeral ECDH (CNSA 1.0). weak: no forward secrecy, 3DES, RC4 or CBC with SHA-1.
export const SUITES13 = [
  { id: 0x1302, name: 'TLS_AES_256_GCM_SHA384', cnsa1: true },
  { id: 0x1301, name: 'TLS_AES_128_GCM_SHA256' },
  { id: 0x1303, name: 'TLS_CHACHA20_POLY1305_SHA256' }
];
export const SUITES12 = [
  { id: 0xc02c, name: 'ECDHE-ECDSA-AES256-GCM-SHA384', cnsa1: true },
  { id: 0xc030, name: 'ECDHE-RSA-AES256-GCM-SHA384', cnsa1: true },
  { id: 0xc02b, name: 'ECDHE-ECDSA-AES128-GCM-SHA256' },
  { id: 0xc02f, name: 'ECDHE-RSA-AES128-GCM-SHA256' },
  { id: 0xcca9, name: 'ECDHE-ECDSA-CHACHA20-POLY1305' },
  { id: 0xcca8, name: 'ECDHE-RSA-CHACHA20-POLY1305' },
  { id: 0x009f, name: 'DHE-RSA-AES256-GCM-SHA384' },
  { id: 0x009e, name: 'DHE-RSA-AES128-GCM-SHA256' },
  { id: 0xc024, name: 'ECDHE-ECDSA-AES256-SHA384', cbc: true },
  { id: 0xc028, name: 'ECDHE-RSA-AES256-SHA384', cbc: true },
  { id: 0xc00a, name: 'ECDHE-ECDSA-AES256-SHA', cbc: true, weak: true },
  { id: 0xc014, name: 'ECDHE-RSA-AES256-SHA', cbc: true, weak: true },
  { id: 0xc013, name: 'ECDHE-RSA-AES128-SHA', cbc: true, weak: true },
  { id: 0x009d, name: 'RSA-AES256-GCM-SHA384', noPfs: true, weak: true },
  { id: 0x009c, name: 'RSA-AES128-GCM-SHA256', noPfs: true, weak: true },
  { id: 0x0035, name: 'RSA-AES256-SHA', noPfs: true, weak: true },
  { id: 0x002f, name: 'RSA-AES128-SHA', noPfs: true, weak: true },
  { id: 0x000a, name: 'RSA-3DES-EDE-CBC-SHA', noPfs: true, weak: true, broken: true },
  { id: 0x0005, name: 'RSA-RC4-SHA', noPfs: true, weak: true, broken: true }
];

// signature_algorithms we offer: everything common, including ML-DSA (0x0904-0x0906), so no server refuses us for that.
const SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0203, 0x0201];
const HRR_RANDOM = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');

const u16 = n => Buffer.from([(n >> 8) & 255, n & 255]);
const u24 = n => Buffer.from([(n >> 16) & 255, (n >> 8) & 255, n & 255]);
const vec8 = b => Buffer.concat([Buffer.from([b.length]), b]);
const vec16 = b => Buffer.concat([u16(b.length), b]);
const ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);
const list16 = ids => vec16(Buffer.concat(ids.map(u16)));
const isIp = h => net.isIP(String(h || '')) !== 0;

// Builds one ClientHello record. version: the highest version offered; tls13 adds supported_versions [1.3] and an
// empty key_share. suites and groups are IANA code points.
export function clientHello({ host, version = 0x0303, suites, groups = CLASSIC_GROUPS }) {
  const tls13 = version === 0x0304;
  const exts = [];
  if (host && !isIp(host)) { const name = Buffer.from(host, 'ascii'); exts.push(ext(0, vec16(Buffer.concat([Buffer.from([0]), vec16(name)])))); }
  exts.push(ext(10, list16(groups)));
  exts.push(ext(11, vec8(Buffer.from([0]))));
  exts.push(ext(13, list16(SIG_ALGS)));
  exts.push(ext(23, Buffer.alloc(0)));                 // extended_master_secret
  exts.push(ext(0xff01, Buffer.from([0])));            // renegotiation_info (empty)
  if (tls13) {
    exts.push(ext(43, vec8(u16(0x0304))));              // supported_versions: TLS 1.3 only
    exts.push(ext(45, vec8(Buffer.from([1]))));         // psk_key_exchange_modes: psk_dhe_ke
    exts.push(ext(51, vec16(Buffer.alloc(0))));         // key_share: empty on purpose (forces HelloRetryRequest)
  }
  const body = Buffer.concat([
    u16(tls13 ? 0x0303 : version), randomBytes(32), vec8(tls13 ? randomBytes(32) : Buffer.alloc(0)),
    list16(suites), vec8(Buffer.from([0])), vec16(Buffer.concat(exts))
  ]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16]), u16(0x0301), u16(hs.length), hs]);
}

// Reads the server's first answer from the bytes received so far. Returns null while more bytes are needed, else
// { kind: 'alert', level, description } | { kind: 'hello', hrr, version, suite, group } | { kind: 'other' }.
export function parseServerAnswer(buf) {
  if (buf.length < 5) return null;
  const type = buf[0], len = buf.readUInt16BE(3);
  if (type === 21) { if (buf.length < 7) return null; return { kind: 'alert', level: buf[5], description: buf[6] }; }
  if (type !== 22) return { kind: 'other' };
  if (buf.length < 5 + len) return null;
  const hs = buf.subarray(5, 5 + len);
  if (hs.length < 4 || hs[0] !== 2) return { kind: 'other' };
  const body = hs.subarray(4, 4 + ((hs[1] << 16) | (hs[2] << 8) | hs[3]));
  let p = 0;
  let version = body.readUInt16BE(p); p += 2;
  const random = body.subarray(p, p + 32); p += 32;
  const sidLen = body[p]; p += 1 + sidLen;
  const suite = body.readUInt16BE(p); p += 2;
  p += 1;                                                   // compression
  let group = null;
  const hrr = random.equals(HRR_RANDOM);
  if (p + 2 <= body.length) {
    const end = p + 2 + body.readUInt16BE(p); p += 2;
    while (p + 4 <= end) {
      const t = body.readUInt16BE(p), l = body.readUInt16BE(p + 2), d = body.subarray(p + 4, p + 4 + l);
      if (t === 43 && l >= 2) version = d.readUInt16BE(0);
      if (t === 51 && l >= 2) group = d.readUInt16BE(0);   // HRR: selected_group; ServerHello: the share's group
      p += 4 + l;
    }
  }
  return { kind: 'hello', hrr, version, suite, group };
}

// Sends one ClientHello and returns the parsed answer, or { kind: 'closed' | 'timeout' | 'error' }.
export function ask(host, port, hello, { timeoutMs = 4000, connect = net.connect } = {}) {
  return new Promise(resolve => {
    let buf = Buffer.alloc(0), done = false;
    const sock = connect({ host, port });
    const finish = r => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); resolve(r); };
    const timer = setTimeout(() => finish({ kind: 'timeout' }), timeoutMs);
    sock.on('connect', () => sock.write(hello));
    sock.on('data', d => { buf = Buffer.concat([buf, d]); const r = parseServerAnswer(buf); if (r) finish(r); });
    sock.on('error', e => finish({ kind: 'error', error: e.code || e.message }));
    sock.on('close', () => finish({ kind: 'closed' }));
  });
}

// Probes one endpoint. Returns { target, reachable, versions{}, groups[], suites13[], suites12[], error }.
export async function probeEndpoint(host, port = 443, opts = {}) {
  const q = hello => ask(host, port, hello, opts);
  const target = `${host}:${port}`;
  // Reachable at all? A TLS 1.2-or-1.3 hello with everything common.
  const first = await q(clientHello({ host, version: 0x0303, suites: [...SUITES12.map(s => s.id)] }));
  const first13 = await q(clientHello({ host, version: 0x0304, suites: SUITES13.map(s => s.id), groups: CLASSIC_GROUPS }));
  if (first.kind !== 'hello' && first.kind !== 'alert' && first13.kind !== 'hello' && first13.kind !== 'alert') {
    return { target, reachable: false, error: first.error || first.kind };
  }
  const versions = {};
  versions['TLS 1.3'] = first13.kind === 'hello' && first13.version === 0x0304;
  for (const [name, v] of Object.entries(VERSIONS)) {
    if (v === 0x0304) continue;
    const r = await q(clientHello({ host, version: v, suites: SUITES12.map(s => s.id) }));
    versions[name] = r.kind === 'hello' && r.version === v;
  }
  const groups = [], suites13 = [], suites12 = [];
  if (versions['TLS 1.3']) {
    for (const g of GROUPS) {
      const r = await q(clientHello({ host, version: 0x0304, suites: SUITES13.map(s => s.id), groups: [g.id] }));
      if (r.kind === 'hello' && r.version === 0x0304 && (r.group === g.id || r.group === null)) groups.push(g.name);
    }
    for (const s of SUITES13) {
      const r = await q(clientHello({ host, version: 0x0304, suites: [s.id], groups: CLASSIC_GROUPS }));
      if (r.kind === 'hello' && r.suite === s.id) suites13.push(s.name);
    }
  }
  if (versions['TLS 1.2']) {
    for (const s of SUITES12) {
      const r = await q(clientHello({ host, version: 0x0303, suites: [s.id] }));
      if (r.kind === 'hello' && r.version === 0x0303 && r.suite === s.id) suites12.push(s.name);
    }
  }
  return { target, reachable: true, versions, groups, suites13, suites12 };
}
