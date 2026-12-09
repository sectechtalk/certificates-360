// Hardening > Why not convert a CA to PQC: why an existing RSA or ECDSA AD CS CA cannot simply be switched to ML-DSA,
// and the plan that works instead (a new ML-DSA hierarchy next to the old one). Data only; app.js renders it and adds
// a live table of the CAs c360 read from AD CS. Classic script: the browser gets window.C360_PQCPLAN, Node tests get
// module.exports. Ships in the public repo, so it names no site, CA or host (tests/pqcplan.test.mjs checks this).
(function (root) {
  const SUMMARY = 'An AD CS CA gets its key algorithm once, when it is installed. ML-DSA (FIPS 204) needs a CA that was installed as ML-DSA from the start, on an up-to-date Windows Server 2025, under an ML-DSA root, and it can only issue signing certificates to clients that understand ML-DSA. An existing RSA issuing CA can keep issuing what it issues today, but it cannot become a post-quantum CA. The way to "go PQC" is a second, ML-DSA CA hierarchy next to the classical one, and a move of each use case to it as its clients become ready.';

  // Each reason: what blocks the conversion, what c360 can see about it, and the source.
  const REASONS = [
    {
      id: 'no-migration', title: 'There is no in-place migration',
      why: 'The CA key algorithm, key storage provider and signature algorithm are chosen when Active Directory Certificate Services is installed. Renewing the CA certificate can make a new key, but only of the same kind: there is no renewal or setting that turns an RSA CA into an ML-DSA CA. Microsoft states that ML-DSA does not support in-place migration of an existing CA.',
      result: 'An existing RSA or ECDSA CA stays RSA or ECDSA for its whole life. Going PQC means installing a new CA with a new name and a new key.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    },
    {
      id: 'os', title: 'The CA server needs Windows Server 2025 with the 2026-05 update or later',
      why: 'ML-DSA in AD CS arrived in Windows Server 2025 with the May 2026 security update (KB5087539, build 26100.32860) or a later cumulative update, through the Microsoft Software Key Storage Provider (CNG). Older builds and Windows Server 2022 or earlier do not offer the ML-DSA providers at all.',
      result: 'A CA on an earlier build would need patching even to host an ML-DSA CA, and the existing CA on it would still be RSA.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    },
    {
      id: 'chain', title: 'The whole chain must be ML-DSA, so the root must be too',
      why: 'A post-quantum issuing CA under an RSA root is only as strong as the RSA root signature: a quantum attacker who can forge the root signature can forge the whole chain. Microsoft notes that full post-quantum protection needs ML-DSA signatures across the entire certificate chain. An issuing CA certificate is signed by its parent, so an RSA root can only produce RSA-signed CA certificates.',
      result: 'A PQC issuing CA needs its own ML-DSA root (offline, like the classical one), and clients need that new root in their trusted root store.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    },
    {
      id: 'clients', title: 'Most clients cannot validate ML-DSA certificates yet',
      why: 'Windows validates ML-DSA certificates only on Windows 11 24H2 or 25H2 and Windows Server 2025 with the October 2025 update (KB5067036) or later. Older Windows, most Linux and macOS TLS stacks, browsers for public TLS, network appliances, printers and many applications do not. If the CA they rely on switched to ML-DSA, every certificate it issued from then on would fail validation on those clients.',
      result: 'Switching the CA everyone uses would break logons, TLS, Wi-Fi and VPN on every client that is not ready. A separate PQC CA lets you move only the clients that are.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    },
    {
      id: 'uses', title: 'ML-DSA is signatures only, so many templates cannot move',
      why: 'ML-DSA is a signature algorithm. An ML-DSA key cannot encrypt or agree a key, so templates that need key encipherment or key agreement cannot use it: EFS, S/MIME encryption (Secure Email), key archival and recovery, and classic RSA key transport. Domain controller and Kerberos (PKINIT) and smart card logon certificates also depend on client and DC support that is not there yet. NDES (SCEP) is not available on an ML-DSA CA.',
      result: 'Domain controller, Kerberos, EFS, Secure Email, smart card logon and NDES certificates stay on the classical CA. Web server, computer authentication, user signature and code signing can move to the PQC CA.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    },
    {
      id: 'risk', title: 'Reinstalling the existing CA would cut off what it already issued',
      why: 'Removing the role and reinstalling under the same name with a new key would orphan every certificate the CA issued: their CRLs and AIA would stop being signed by the same key, revocation would break, and every relying party would need the new chain at once.',
      result: 'The safe path keeps the classical CA running until its last certificate expires, and builds the PQC CA alongside it.',
      source: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview'
    }
  ];

  const OPTIONS = [
    { option: 'Convert the existing CA to ML-DSA', verdict: 'Not possible', note: 'No in-place migration; renewal keeps the key algorithm.' },
    { option: 'Remove AD CS and reinstall the same CA as ML-DSA', verdict: 'Do not', note: 'Breaks revocation for everything already issued and every client that cannot validate ML-DSA, all at once.' },
    { option: 'New ML-DSA issuing CA under the existing RSA root', verdict: 'Not recommended', note: 'The CA certificate is RSA-signed, so the chain is not post-quantum. Microsoft asks for ML-DSA across the whole chain.' },
    { option: 'New ML-DSA root and issuing CA next to the classical pair', verdict: 'Recommended', note: 'Classical CA keeps the classical templates; PQC CA gets the signature-only PQC templates; clients move as they become ready.' }
  ];

  // The plan, in order.
  const PLAN = [
    'Build an offline ML-DSA-87 root CA and an ML-DSA issuing CA on Windows Server 2025 with the 2026-05 update or later (a new install, new names, new keys). Publish the new root to Active Directory and the new CDP and AIA over http.',
    'Publish the post-quantum templates (ML-DSA, signature only: web server, computer authentication, user signature, code signing) on the PQC issuing CA only.',
    'Keep the classical templates (RSA 3072 or more, or ECDSA P-384, SHA-256 or more) on the classical issuing CA, including domain controller, Kerberos, EFS, Secure Email and smart card logon.',
    'Distribute the ML-DSA root to clients that can use it (Windows 11 24H2 or 25H2, Windows Server 2025, with KB5067036 or later) and test enrollment and validation on them.',
    'Move use cases one by one: when every relying party of a service can validate ML-DSA, reissue its certificate from the PQC CA. Track what is left on the PQC readiness page.',
    'Leave the classical CA running until nothing depends on it, then stop issuing from it and let its last certificates expire. Never delete it while its certificates are still in use.'
  ];

  // Wording for the live table: how c360 classifies a CA it read.
  const VERDICTS = {
    pqc: 'Already post-quantum (ML-DSA key).',
    classical: 'Classical key: cannot be converted. Needs a new ML-DSA CA install next to it.',
    unknown: 'Key algorithm not reported by the collector.'
  };

  const SOURCES = [
    { label: 'Microsoft: ML-DSA in Active Directory Certificate Services', url: 'https://learn.microsoft.com/windows-server/identity/ad-cs/ml-dsa-overview' },
    { label: 'NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)', url: 'https://csrc.nist.gov/pubs/fips/204/final' },
    { label: 'NSA: Immediate Actions to Push Toward Post-Quantum (December 2026)', url: 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF' }
  ];

  const isPqcAlgorithm = s => /ml-?dsa|slh-?dsa|2\.16\.840\.1\.101\.3\.4\.3\.(1[7-9]|2\d)/i.test(String(s || ''));
  const verdict = n => (isPqcAlgorithm(n.keyAlgorithm) || isPqcAlgorithm(n.signatureAlgorithm) ? 'pqc' : n.keyAlgorithm ? 'classical' : 'unknown');

  const data = { SUMMARY, REASONS, OPTIONS, PLAN, VERDICTS, SOURCES, isPqcAlgorithm, verdict };
  if (typeof module === 'object' && module.exports) module.exports = data;
  else root.C360_PQCPLAN = data;
})(typeof window === 'undefined' ? globalThis : window);
