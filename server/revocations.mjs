// ServiceNow-driven revocation, read-only. Each "Certificate Revocation" request (from the servicenow collector) is
// matched to its certificate by serial number. c360 shows where the certificate is used before anything happens (the
// blast radius) and, once the CA has revoked it, proves it: the CA's own record says Revoked, and for certificates c360
// holds in full (DER) the CRL lists the serial and OCSP answers revoked. c360 never revokes anything and never writes to
// ServiceNow; the evidence text is for a person to paste into the ticket.

export const STAGES = ['Not in inventory', 'Waiting for revocation', 'Revoked at CA', 'Proven'];

export const normalizeSerial = s => String(s || '').toLowerCase().replace(/[^0-9a-f]/g, '').replace(/^0+(?=.)/, '');

function blastRadius(cert, inv) {
  const others = cert.keyId ? inv.certificates.filter(c => c.keyId === cert.keyId && c.id !== cert.id && c.status !== 'Revoked' && c.daysRemaining >= 0) : [];
  return {
    places: cert.allocations,
    computers: [...new Set(cert.allocations.map(a => a.host))],
    shared: cert.shared,
    keyProtection: cert.keyProtection,
    otherCertificatesOnSameKey: others.map(c => ({ id: c.id, name: c.commonName || c.subject, expires: c.notAfter }))
  };
}

// proofs: sysId -> { ranAt, crlListed, ocspRevoked, checks } from POST /api/revocations/:sysId/prove
export function matchRevocations(requests, inv, proofs = {}) {
  const bySerial = new Map();
  for (const c of inv.certificates) {
    const s = normalizeSerial(c.serial);
    if (!s) continue;
    if (!bySerial.has(s)) bySerial.set(s, []);
    bySerial.get(s).push(c);
  }
  return requests.map(r => {
    const serial = normalizeSerial(r.serialNumber);
    let certs = serial ? bySerial.get(serial) || [] : [];
    // The same serial from two CAs is possible: prefer the certificate whose issuer matches the CA named in the ticket.
    if (certs.length > 1 && r.ca) {
      const ca = r.ca.toLowerCase();
      const hit = certs.filter(c => `${c.issuer || ''} ${c.provider || ''}`.toLowerCase().includes(ca) || ca.includes((c.issuerCommonName || '~').toLowerCase()));
      if (hit.length) certs = hit;
    }
    const cert = certs[0] || null;
    const proof = proofs[r.sysId] || null;
    const revokedAtCa = Boolean(cert && cert.observations.some(o => o.status === 'Revoked'));
    const proven = revokedAtCa && (!cert.der ? true : Boolean(proof && (proof.crlListed || proof.ocspRevoked)));
    const stage = !cert ? STAGES[0] : !revokedAtCa ? STAGES[1] : proven ? STAGES[3] : STAGES[2];
    return {
      ...r, serialNormalized: serial, stage,
      ambiguous: certs.length > 1,
      certificateId: cert?.id || null,
      certificate: cert ? { name: cert.commonName || cert.subject, issuer: cert.issuerCommonName || cert.issuer, provider: cert.provider,
        expires: cert.notAfter, status: cert.status, hasDer: Boolean(cert.der), sources: cert.sources } : null,
      blastRadius: cert ? blastRadius(cert, inv) : null,
      proof: proof || null,
      proofBasis: !revokedAtCa ? null : cert.der ? (proof ? 'CRL / OCSP checked by c360' : 'CA record says Revoked; run the proof for CRL and OCSP') : 'CA record says Revoked (c360 has no DER, so no CRL/OCSP URLs to check)',
      evidence: cert ? evidenceText(r, cert, revokedAtCa, proof) : null
    };
  });
}

export function evidenceText(r, cert, revokedAtCa, proof) {
  const lines = [
    `Certificates 360 evidence for ${r.number || r.sysId}`,
    `Certificate: ${cert.commonName || cert.subject}; serial ${cert.serial}; issuer ${cert.issuerCommonName || cert.issuer}; expires ${String(cert.notAfter).slice(0, 10)}`,
    `Installed on: ${cert.allocations.length ? [...new Set(cert.allocations.map(a => a.host))].join(', ') : 'no collector finds it installed'}${cert.shared ? ' (shared)' : ''}`,
    `CA record: ${revokedAtCa ? 'Revoked' : 'not revoked yet'} (sources: ${cert.sources.join(', ')})`
  ];
  if (proof) lines.push(`CRL: ${proof.crlListed ? 'serial listed (revoked)' : 'serial not listed'}; OCSP: ${proof.ocspRevoked ? 'revoked' : proof.ocspStatus || 'no answer'}; checked ${proof.ranAt}`);
  return lines.join('\n');
}

// Reads a testCertificate() result: is the serial on a CRL, and did OCSP say revoked?
export function proofFromTest(result) {
  const flat = (result.checks || []).flatMap(c => [c, ...(c.group || [])]);
  const text = c => `${c.detail || ''}`;
  const ocsp = flat.find(c => /status (GOOD|REVOKED|UNKNOWN)/i.test(text(c)));
  return {
    ranAt: result.ranAt,
    crlListed: flat.some(c => /THIS CERTIFICATE IS REVOKED/.test(text(c))),
    ocspRevoked: flat.some(c => /status REVOKED/.test(text(c))),
    ocspStatus: ocsp ? text(ocsp).match(/status (\w+)/i)[1].toLowerCase() : null,
    checks: result.checks
  };
}
