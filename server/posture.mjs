// Crypto posture: one grade per certificate (ok / info / warn / bad, worst finding wins) and a fleet summary,
// including readiness for shorter public TLS lifetimes. Pure: inventory in, grades out. Read-only like the rest.
//
// Public TLS maximum validity (CA/Browser Forum ballot SC-081), by issuance date:
//   from 2026-03-15: 200 days, from 2027-03-15: 100 days, from 2029-03-15: 47 days (398 days before that).
export const PUBLIC_LIFETIME_STEPS = [
  { from: '2029-03-15', days: 47 },
  { from: '2027-03-15', days: 100 },
  { from: '2026-03-15', days: 200 },
  { from: '1970-01-01', days: 398 }
];
const DAY = 86400000;
const RANK = { ok: 0, info: 1, warn: 2, bad: 3 };

export function publicMaxDays(date) {
  const t = Date.parse(date);
  return PUBLIC_LIFETIME_STEPS.find(s => t >= Date.parse(s.from)).days;
}
// Publicly trusted = Let's Encrypt (any public ACME CA) or anything the CT-log collector found.
export const isPublic = c => /^Let's Encrypt$/.test(c.provider || '') || (c.sources || []).includes('ct');
export const lifetimeDays = c => (c.notBefore ? Math.round((Date.parse(c.notAfter) - Date.parse(c.notBefore)) / DAY) : null);

// Which certificates are graded: the ones someone owns. Windows device certificates, revoked, replaced and expired
// history rows are not (see model.mjs).
export const inScope = c => !c.platform && c.status !== 'Revoked' && !c.replacedBy && !c.expiredHistory;

export function postureFindings(cert, key, now = new Date()) {
  const f = [];
  const add = (sev, check, detail) => f.push({ sev, check, detail });
  // Expiry (already graded by model.mjs)
  if (cert.expiryGrade === 'bad') add('bad', 'Expiry', cert.daysRemaining < 0 ? `Expired ${-cert.daysRemaining} days ago and still installed` : `Expires in ${cert.daysRemaining} days`);
  else if (cert.expiryGrade === 'warn') add('warn', 'Expiry', `Expires in ${cert.daysRemaining} days`);
  // Key strength
  const alg = cert.keyAlgorithm || key?.algorithm || '';
  const rsa = alg.match(/^RSA\s*(\d+)/i);
  if (rsa && Number(rsa[1]) < 2048) add('bad', 'Key size', `${alg}: below the 2048-bit minimum`);
  else if (rsa && Number(rsa[1]) === 2048 && cert.isCA) add('info', 'Key size', 'RSA 2048 on a CA certificate: use 3072+ or P-384 for the next CA key');
  else if (!alg) add('info', 'Key size', 'Key algorithm not reported by the source');
  // Signature
  if (cert.signatureHash === 'sha1' && !cert.selfSigned) add('bad', 'Signature', 'Signed with SHA-1');
  // Private key protection
  const prot = cert.keyProtection || key?.protection || null;
  if (prot === 'software') add('warn', 'Key protection', 'Private key in software, not in an HSM or TPM');
  if (key && key.extractable === true) add('warn', 'Key protection', 'Private key is exportable');
  // Shared certificate = one private key on several machines
  if (cert.shared) add('warn', 'Shared', `Installed in ${cert.allocations.length} places: one private key on several machines`);
  // Shadow: a live public certificate c360 cannot account for
  for (const r of cert.shadow || []) add('warn', 'Shadow', r);
  // Lifetime and renewal
  const life = lifetimeDays(cert);
  if (isPublic(cert)) {
    if (life !== null && cert.notBefore && life > publicMaxDays(cert.notBefore) + 1) add('bad', 'Lifetime', `${life}-day lifetime is longer than public CAs could issue on ${cert.notBefore.slice(0, 10)} (${publicMaxDays(cert.notBefore)} days)`);
    if (cert.renewal === 'Manual') add('warn', '47-day readiness', 'Public certificate renewed by hand: at 47-day lifetimes (from 2029-03-15) that is about 8 renewals a year');
  } else if (!cert.isCA && life !== null && life > 398) {
    add('info', 'Lifetime', `${life}-day lifetime: fine for a private CA, but plan for shorter lifetimes and automation`);
  }
  return f;
}

export function postureGrade(findings) {
  return findings.reduce((g, x) => (RANK[x.sev] > RANK[g] ? x.sev : g), 'ok');
}

export function applyPosture(inv, now = new Date()) {
  const keys = new Map(inv.keys.map(k => [k.id, k]));
  for (const c of inv.certificates) {
    if (!inScope(c)) { c.posture = null; continue; }
    const findings = postureFindings(c, c.keyId ? keys.get(c.keyId) : null, now);
    c.posture = { grade: postureGrade(findings), findings };
  }
  const graded = inv.certificates.filter(c => c.posture);
  const pub = graded.filter(isPublic);
  const automated = list => list.filter(c => c.renewal !== 'Manual').length;
  const pct = (n, d) => (d ? Math.round((100 * n) / d) : null);
  inv.summary.posture = {
    graded: graded.length,
    byGrade: graded.reduce((o, c) => ((o[c.posture.grade] = (o[c.posture.grade] || 0) + 1), o), {}),
    byCheck: graded.reduce((o, c) => { for (const ch of new Set(c.posture.findings.filter(x => x.sev !== 'ok').map(x => x.check))) o[ch] = (o[ch] || 0) + 1; return o; }, {}),
    automatedPct: pct(automated(graded), graded.length),
    publicCount: pub.length,
    publicAutomatedPct: pct(automated(pub), pub.length),
    hardwareKeyPct: pct(graded.filter(c => ['hsm', 'tpm', 'smartcard'].includes(c.keyProtection)).length, graded.length),
    // RSA and ECC are both broken by a large quantum computer: every one of these is on the post-quantum list.
    quantumVulnerable: graded.filter(c => /^(RSA|EC)/i.test(c.keyAlgorithm || '')).length,
    publicMaxDaysNow: publicMaxDays(now.toISOString())
  };
  return inv;
}
