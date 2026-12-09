// PQC readiness > "Safe TLS cipher suites" and "Key exchange groups": every TLS cipher suite and key exchange group that
// at least one public guideline still recommends, with what each source says and a 0-100 safety score.
// The score is the average of the points each source gives (POINTS below), so it is only as arbitrary as the sources.
// Sources, as read on 2026-12-03:
//   IANA      TLS registry "Recommended" column (Y / N / D)            https://www.iana.org/assignments/tls-parameters/
//   Mozilla   Server Side TLS guidelines 6.0 (modern / intermediate)    https://ssl-config.mozilla.org/guidelines/latest.json
//   NIST      SP 800-52 Rev. 2, approved cipher suites and groups       https://doi.org/10.6028/NIST.SP.800-52r2
//   BSI       TR-02102-2 version 2026-01, recommended, "use up to" year https://www.bsi.bund.de/ (TR-02102-2)
//   CNSA      NSA CNSA 1.0 TLS profile (RFC 9151) and CNSA 2.0 (ML-KEM-1024)
//   SSL Labs  SSL Server Rating Guide 2009r, cipher strength score (256 bits = 100, 128 bits = 80)
// Data only; app.js renders it. Classic script: the browser gets window.C360_CIPHERS, Node tests get module.exports.
(function (root) {
  const SOURCES = [
    { key: 'iana', label: 'IANA Recommended', url: 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml', what: 'IETF TLS registry. Y = recommended, N = not recommended (not necessarily flawed), D = discouraged.' },
    { key: 'mozilla', label: 'Mozilla 6.0', url: 'https://ssl-config.mozilla.org/guidelines/latest.json', what: 'Mozilla Server Side TLS guidelines 6.0: Modern (TLS 1.3 only) and Intermediate (TLS 1.2 and 1.3) configurations.' },
    { key: 'nist', label: 'NIST SP 800-52r2', url: 'https://doi.org/10.6028/NIST.SP.800-52r2', what: 'US federal TLS guideline: the cipher suites and groups approved for government systems (FIPS algorithms only).' },
    { key: 'bsi', label: 'BSI TR-02102-2 (2026-01)', url: 'https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf', what: 'German Federal Office for Information Security: recommended suites and groups with the last year to use them.' },
    { key: 'cnsa', label: 'NSA CNSA', url: 'https://www.rfc-editor.org/rfc/rfc9151', what: 'NSA Commercial National Security Algorithm suite: CNSA 1.0 TLS profile (RFC 9151: AES-256-GCM, SHA-384, P-384) and CNSA 2.0 (ML-KEM-1024).' },
    { key: 'ssllabs', label: 'SSL Labs cipher strength', url: 'https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide', what: 'Qualys SSL Labs SSL Server Rating Guide: cipher strength score by key bits (256 or more = 100, 128 = 80).' }
  ];

  // Points per source verdict (0-100). The safety score is the average over the sources that rate the item.
  const POINTS = {
    iana: { Y: 100, N: 50, D: 0 },
    mozilla: { Modern: 100, Intermediate: 75, 'Modern and Intermediate': 100, 'Not listed': 25 },
    nist: { Approved: 100, 'Partly approved': 75, 'Not listed': 25 },
    bsi: { '2032+': 100, 'Announced (quantum-safe)': 90, 2031: 80, 2029: 50, 'Not listed': 25 },
    cnsa: { 'CNSA 2.0': 100, 'CNSA 1.0 and 2.0': 100, 'CNSA 1.0 + 2.0 (hybrid)': 100, 'CNSA 1.0': 75, No: 25 },
    ssllabs: { 256: 100, 128: 80 }
  };

  // TLS cipher suites. bits = symmetric key size. Only suites with forward secrecy and either AEAD or SHA-2 HMAC.
  const s = (name, code, tls, kx, auth, enc, bits, aead, iana, mozilla, nist, bsi, cnsa) => ({ name, code, tls, kx, auth, enc, bits, aead, iana, mozilla, nist, bsi, cnsa });
  const SUITES = [
    s('TLS_AES_256_GCM_SHA384', '0x13,0x02', '1.3', 'Any (group)', 'Any (certificate)', 'AES-256-GCM', 256, true, 'Y', 'Modern and Intermediate', 'Approved', '2032+', 'CNSA 1.0 and 2.0'),
    s('TLS_AES_128_GCM_SHA256', '0x13,0x01', '1.3', 'Any (group)', 'Any (certificate)', 'AES-128-GCM', 128, true, 'Y', 'Modern and Intermediate', 'Approved', '2032+', 'No'),
    s('TLS_CHACHA20_POLY1305_SHA256', '0x13,0x03', '1.3', 'Any (group)', 'Any (certificate)', 'ChaCha20-Poly1305', 256, true, 'Y', 'Modern and Intermediate', 'Not listed', 'Not listed', 'No'),
    s('TLS_AES_128_CCM_SHA256', '0x13,0x04', '1.3', 'Any (group)', 'Any (certificate)', 'AES-128-CCM', 128, true, 'Y', 'Not listed', 'Approved', '2032+', 'No'),
    s('TLS_AES_128_CCM_8_SHA256', '0x13,0x05', '1.3', 'Any (group)', 'Any (certificate)', 'AES-128-CCM-8 (short tag)', 128, true, 'N', 'Not listed', 'Approved', 'Not listed', 'No'),
    s('TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', '0xC0,0x2C', '1.2', 'ECDHE', 'ECDSA', 'AES-256-GCM', 256, true, 'Y', 'Intermediate', 'Approved', 2031, 'CNSA 1.0'),
    s('TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', '0xC0,0x30', '1.2', 'ECDHE', 'RSA', 'AES-256-GCM', 256, true, 'Y', 'Intermediate', 'Approved', 2031, 'CNSA 1.0'),
    s('TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', '0xC0,0x2B', '1.2', 'ECDHE', 'ECDSA', 'AES-128-GCM', 128, true, 'Y', 'Intermediate', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', '0xC0,0x2F', '1.2', 'ECDHE', 'RSA', 'AES-128-GCM', 128, true, 'Y', 'Intermediate', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', '0xCC,0xA9', '1.2', 'ECDHE', 'ECDSA', 'ChaCha20-Poly1305', 256, true, 'Y', 'Intermediate', 'Not listed', 'Not listed', 'No'),
    s('TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', '0xCC,0xA8', '1.2', 'ECDHE', 'RSA', 'ChaCha20-Poly1305', 256, true, 'Y', 'Intermediate', 'Not listed', 'Not listed', 'No'),
    s('TLS_ECDHE_ECDSA_WITH_AES_256_CCM', '0xC0,0xAD', '1.2', 'ECDHE', 'ECDSA', 'AES-256-CCM', 256, true, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_ECDSA_WITH_AES_128_CCM', '0xC0,0xAC', '1.2', 'ECDHE', 'ECDSA', 'AES-128-CCM', 128, true, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384', '0xC0,0x24', '1.2', 'ECDHE', 'ECDSA', 'AES-256-CBC + HMAC-SHA384', 256, false, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', '0xC0,0x28', '1.2', 'ECDHE', 'RSA', 'AES-256-CBC + HMAC-SHA384', 256, false, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256', '0xC0,0x23', '1.2', 'ECDHE', 'ECDSA', 'AES-128-CBC + HMAC-SHA256', 128, false, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', '0xC0,0x27', '1.2', 'ECDHE', 'RSA', 'AES-128-CBC + HMAC-SHA256', 128, false, 'N', 'Not listed', 'Approved', 2031, 'No'),
    s('TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', '0x00,0x9F', '1.2', 'DHE', 'RSA', 'AES-256-GCM', 256, true, 'D', 'Not listed', 'Approved', 2029, 'CNSA 1.0'),
    s('TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', '0x00,0x9E', '1.2', 'DHE', 'RSA', 'AES-128-GCM', 128, true, 'D', 'Not listed', 'Approved', 2029, 'No'),
    s('TLS_DHE_RSA_WITH_AES_256_CCM', '0xC0,0x9F', '1.2', 'DHE', 'RSA', 'AES-256-CCM', 256, true, 'D', 'Not listed', 'Approved', 2029, 'No'),
    s('TLS_DHE_RSA_WITH_AES_128_CCM', '0xC0,0x9E', '1.2', 'DHE', 'RSA', 'AES-128-CCM', 128, true, 'D', 'Not listed', 'Approved', 2029, 'No'),
    s('TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256', '0xCC,0xAA', '1.2', 'DHE', 'RSA', 'ChaCha20-Poly1305', 256, true, 'D', 'Not listed', 'Not listed', 'Not listed', 'No')
  ];

  // TLS key exchange groups (supported_groups). quantumSafe: has an ML-KEM part. No SSL Labs score for groups.
  const g = (name, code, type, quantumSafe, iana, mozilla, nist, bsi, cnsa) => ({ name, code, type, quantumSafe, iana, mozilla, nist, bsi, cnsa });
  const GROUPS = [
    g('SecP384r1MLKEM1024', 4589, 'Hybrid (P-384 + ML-KEM-1024)', true, 'N', 'Not listed', 'Approved', 'Announced (quantum-safe)', 'CNSA 1.0 + 2.0 (hybrid)'),
    g('SecP256r1MLKEM768', 4587, 'Hybrid (P-256 + ML-KEM-768)', true, 'N', 'Not listed', 'Approved', 'Announced (quantum-safe)', 'No'),
    g('X25519MLKEM768', 4588, 'Hybrid (X25519 + ML-KEM-768)', true, 'Y', 'Modern and Intermediate', 'Partly approved', 'Not listed', 'No'),
    g('MLKEM1024', 514, 'Post-quantum (ML-KEM-1024)', true, 'N', 'Not listed', 'Approved', 'Not listed', 'CNSA 2.0'),
    g('MLKEM768', 513, 'Post-quantum (ML-KEM-768)', true, 'N', 'Not listed', 'Approved', 'Not listed', 'No'),
    g('secp384r1', 24, 'Elliptic curve (P-384)', false, 'Y', 'Modern and Intermediate', 'Approved', 2031, 'CNSA 1.0'),
    g('secp256r1', 23, 'Elliptic curve (P-256)', false, 'Y', 'Modern and Intermediate', 'Approved', 2031, 'No'),
    g('secp521r1', 25, 'Elliptic curve (P-521)', false, 'N', 'Not listed', 'Approved', 2031, 'No'),
    g('x25519', 29, 'Elliptic curve (Curve25519)', false, 'Y', 'Modern and Intermediate', 'Not listed', 'Not listed', 'No'),
    g('x448', 30, 'Elliptic curve (Curve448)', false, 'Y', 'Not listed', 'Not listed', 'Not listed', 'No'),
    g('brainpoolP384r1tls13', 32, 'Elliptic curve (Brainpool P-384)', false, 'N', 'Not listed', 'Not listed', 2031, 'No'),
    g('brainpoolP256r1tls13', 31, 'Elliptic curve (Brainpool P-256)', false, 'N', 'Not listed', 'Not listed', 2031, 'No'),
    g('brainpoolP512r1tls13', 33, 'Elliptic curve (Brainpool P-512)', false, 'N', 'Not listed', 'Not listed', 2031, 'No'),
    g('ffdhe4096', 258, 'Finite field DH (4096)', false, 'N', 'Not listed', 'Approved', 2031, 'CNSA 1.0'),
    g('ffdhe3072', 257, 'Finite field DH (3072)', false, 'N', 'Not listed', 'Approved', 2031, 'CNSA 1.0')
  ];

  const pts = (src, v) => POINTS[src][String(v)];
  function score(item) {
    const keys = ['iana', 'mozilla', 'nist', 'bsi', 'cnsa', ...(item.bits ? ['ssllabs'] : [])];
    const vals = keys.map(k => pts(k, k === 'ssllabs' ? item.bits : item[k]));
    return Math.round(vals.reduce((a, b) => a + b, 0) / vals.length);
  }
  const band = n => (n >= 85 ? 'Best' : n >= 70 ? 'Good' : n >= 50 ? 'Acceptable' : 'Only if needed');

  const NOTE = 'Safety score 0-100: the average of the points each source gives (IANA Y 100, N 50, D 0; Mozilla Modern 100, Intermediate 75, not listed 25; NIST approved 100, partly 75, not listed 25 (for groups: SP 800-52r2 names P-256 and P-384, other groups count as approved when every part is a FIPS algorithm: FIPS 186 curves, SP 800-56A ffdhe groups, FIPS 203 ML-KEM); BSI until 2032+ 100, announced quantum-safe hybrid 90, until 2031 80, until 2029 50, not listed 25; CNSA 2.0, or CNSA 1.0 and 2.0, 100, CNSA 1.0 75, no 25; SSL Labs cipher strength 256 bits 100, 128 bits 80). Bands: 85+ Best, 70+ Good, 50+ Acceptable, below 50 only if a client needs it. "Not listed" is not "broken": ChaCha20 scores lower only because NIST, BSI and CNSA list FIPS algorithms only. No cipher suite is quantum-safe by itself: post-quantum protection in TLS comes from the ML-KEM key exchange group, and AES-256 keeps a larger margin against quantum search than AES-128.';

  const data = { SOURCES, POINTS, SUITES, GROUPS, score, band, NOTE };
  if (typeof module === 'object' && module.exports) module.exports = data;
  else root.C360_CIPHERS = data;
})(typeof window === 'undefined' ? globalThis : window);
