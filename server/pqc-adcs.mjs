// Post-quantum (ML-DSA) checks for AD CS: is a PQC CA built the way Microsoft documents it, and do the ML-DSA templates
// it publishes follow Microsoft's template rules? Read-only: the same adcsaudit run as the hardening audit, checked here.
// Source: Microsoft Learn "Post-quantum cryptography in AD CS" and its pages on configuring an ML-DSA CA and ML-DSA
// templates (checked 2026-12-05):
//   - Windows Server 2025 with the 2026-05 security update (KB5087539) or later; a NEW CA install (no in-place migration)
//   - provider "ML-DSA:<44|65|87>#Microsoft Software Key Storage Provider", hash algorithm NoHash
//   - two tiers: standalone offline root, domain-joined (enterprise subordinate) issuing CA
//   - templates: Purpose = Signature, no Key Encipherment / Key Agreement, no EFS or Secure Email EKU, Key Storage
//     Provider category, CA and recipient compatibility Windows Server 2008 or later
// CNSA 2.0 (NSA) asks for ML-DSA-87, so ML-DSA-44 / -65 are flagged.
import { isMlDsaCa } from './adcs-ca.mjs';

export const PQC_MIN_OS = { build: 26100, ubr: 32860, kb: 'KB5087539', name: 'Windows Server 2025 with the 2026-05 security update (KB5087539) or later' };
const REF = {
  overview: 'https://learn.microsoft.com/windows-server/identity/ad-cs/post-quantum-cryptography-overview',
  ca: 'https://learn.microsoft.com/windows-server/identity/ad-cs/configure-ml-dsa-certification-authority',
  templates: 'https://learn.microsoft.com/windows-server/identity/ad-cs/configure-ml-dsa-certificate-templates'
};
const EKU_EFS = '1.3.6.1.4.1.311.10.3.4', EKU_EMAIL = '1.3.6.1.5.5.7.3.4';
const KU_KEY_ENCIPHERMENT = 0x20, KU_KEY_AGREEMENT = 0x08;
const MLDSA = /^ML-?DSA[:-]?(44|65|87)$/i;

export const mlDsaLevel = alg => { const m = MLDSA.exec(String(alg || '').trim()); return m ? Number(m[1]) : null; };
const algLabel = alg => (mlDsaLevel(alg) ? `ML-DSA-${mlDsaLevel(alg)}` : alg || 'classical (not set in the template)');

export function pqcCaChecks({ health = null, hierarchy = [], templates = [], localCa = null, forest = null } = {}) {
  const checks = [];
  if (!health) return checks;
  const ca = health.ca || localCa?.name || null;
  const c = (check, object, title, status, severity, detail, fix, reference) => checks.push({ id: `health|${check}|${object}`.toLowerCase(), check, forest, ca: object, title, status,
    severity: status === 'pass' || status === 'info' ? null : severity, detail, fix, reference });
  const byName = new Map(templates.map(t => [String(t.name).toLowerCase(), t]));
  const published = (localCa?.published || []).map(n => byName.get(String(n).toLowerCase()) || { name: n, displayName: n });
  const pqcCa = isMlDsaCa(health);

  if (!pqcCa) {
    // A classical CA cannot issue ML-DSA certificates: an ML-DSA template published here is a mistake.
    const wrong = published.filter(t => mlDsaLevel(t.keyAlgorithm));
    if (wrong.length) c('pqc-template-on-classical', ca, 'ML-DSA templates only on a post-quantum CA', 'fail', 'medium',
      `${ca} has a classical key but publishes ML-DSA template(s): ${wrong.map(t => t.displayName || t.name).join(', ')}. Requests on them fail or go to the wrong CA.`,
      'Unpublish them here (certsrv.msc > Certificate Templates > Delete) and publish them only on the ML-DSA issuing CA.', REF.templates);
    return checks;
  }

  // ---- The CA itself ----
  const cur = hierarchy.find(n => n.current) || null;
  const level = mlDsaLevel(cur?.keyAlgorithm) ?? mlDsaLevel(String(health.keyProvider || '').split('#')[0]);
  const build = health.osBuild, ubr = health.osUbr;
  const osOk = build !== null && build !== undefined && (build > PQC_MIN_OS.build || (build === PQC_MIN_OS.build && ubr !== null && ubr !== undefined && ubr >= PQC_MIN_OS.ubr));
  c('pqc-os', ca, 'Post-quantum CA: Windows version', build === null || build === undefined ? 'info' : osOk ? 'pass' : 'fail', 'high',
    build === null || build === undefined ? 'Windows build not readable (older collector): rerun the AD CS audit.'
      : `${health.osName || 'Windows'} build ${build}.${ubr ?? '?'}. ML-DSA needs ${PQC_MIN_OS.name} (${PQC_MIN_OS.build}.${PQC_MIN_OS.ubr} or later).`,
    osOk ? 'Nothing to do. Keep the monthly cumulative update current.' : `Install the newest cumulative update on ${ca} (at least ${PQC_MIN_OS.kb}).`, REF.overview);
  c('pqc-alg', ca, 'Post-quantum CA: ML-DSA parameter set', level === 87 ? 'pass' : level ? 'warn' : 'info', 'medium',
    level ? `The CA key is ML-DSA-${level}${level === 87 ? ' (CNSA 2.0).' : '. CNSA 2.0 asks for ML-DSA-87.'}` : `Key algorithm not readable (${health.keyAlgorithm || 'none'}, provider ${health.keyProvider || 'none'}).`,
    level === 87 || !level ? 'Nothing to do.' : 'A CA key cannot change parameter set: build a new ML-DSA-87 issuing CA and move the templates there.', REF.ca);
  const hash = String(health.hashAlgorithm || '');
  c('pqc-hash', ca, 'Post-quantum CA: hash setting NoHash', !hash || /^nohash$/i.test(hash) ? 'pass' : 'warn', 'low',
    `CNGHashAlgorithm = ${hash || '(not set)'}. ML-DSA signs the whole message and needs no separate hash (Microsoft: NoHash).`,
    !hash || /^nohash$/i.test(hash) ? 'Nothing to do.' : 'Set it back with certutil -setreg ca\\csp\\CNGHashAlgorithm NoHash, then restart certsvc (a change).', REF.ca);
  c('pqc-ca-type', ca, 'Post-quantum CA: two tiers (offline root, enterprise issuing CA)', health.caType === 1 ? 'pass' : health.caType === 0 ? 'warn' : 'info', 'medium',
    health.caType === 1 ? `${ca} is an enterprise subordinate (issuing) CA under a separate root.` : health.caType === 0 ? `${ca} is an online enterprise root. Microsoft calls an enterprise root a lab setup; production uses a standalone offline root.` : `CA type ${health.caType ?? 'unknown'}.`,
    health.caType === 0 ? 'Build a standalone offline ML-DSA root, issue a new enterprise subordinate CA from it, and move the templates.' : 'Nothing to do.', REF.ca);
  const root = cur ? walkToRoot(cur, hierarchy) : null;
  if (root && root !== cur) {
    const rootLevel = mlDsaLevel(root.keyAlgorithm);
    c('pqc-root', ca, 'Post-quantum CA: chains to a post-quantum root', rootLevel ? 'pass' : 'fail', 'high',
      rootLevel ? `Root ${root.name} is ML-DSA-${rootLevel}${root.offline ? ' and offline' : ''}.` : `Root ${root.name} is ${root.keyAlgorithm || 'classical'} ${root.keySize || ''}: a quantum computer that breaks the root breaks every ML-DSA certificate under it.`,
      rootLevel ? 'Nothing to do.' : 'Build a separate ML-DSA root (not under the classical root) and issue the PQC CA from it.', REF.ca);
  }

  // ---- Templates this CA publishes ----
  const classical = published.filter(t => !mlDsaLevel(t.keyAlgorithm));
  c('pqc-published-only', ca, 'Post-quantum CA publishes ML-DSA templates only', classical.length ? 'fail' : published.length ? 'pass' : 'info', 'medium',
    classical.length ? `Also publishes classical template(s): ${classical.map(t => t.displayName || t.name).join(', ')}.` : published.length ? `${published.length} template(s), all ML-DSA.` : 'Publishes no templates yet.',
    classical.length ? 'Unpublish the classical templates here and publish them on the classical issuing CA. Post-quantum certificates come from this CA only.' : 'Nothing to do.', REF.templates);
  for (const t of published.filter(x => mlDsaLevel(x.keyAlgorithm))) {
    const name = t.displayName || t.name, problems = [];
    const lv = mlDsaLevel(t.keyAlgorithm);
    if (t.keySpec === 1) problems.push('Purpose is "Encryption" or "Signature and encryption": it must be "Signature" (ML-DSA cannot encrypt)');
    if (t.keyUsage !== null && t.keyUsage !== undefined && (t.keyUsage & (KU_KEY_ENCIPHERMENT | KU_KEY_AGREEMENT))) problems.push('Key Usage includes Key Encipherment or Key Agreement');
    const ekus = [...(t.ekus || []), ...(t.appPolicies || [])];
    if (ekus.includes(EKU_EFS)) problems.push('EKU includes Encrypting File System');
    if (ekus.includes(EKU_EMAIL)) problems.push('EKU includes Secure Email');
    if (t.schemaVersion !== null && t.schemaVersion !== undefined && t.schemaVersion < 3) problems.push(`template version ${t.schemaVersion}: needs version 3+ (Key Storage Provider category, compatibility Windows Server 2008 or later)`);
    const hard = problems.length;
    if (lv !== 87) problems.push(`${algLabel(t.keyAlgorithm)}: CNSA 2.0 asks for ML-DSA-87`);
    if (t.hashAlgorithm && !/^nohash$/i.test(t.hashAlgorithm)) problems.push(`hash ${t.hashAlgorithm}: ML-DSA templates use NoHash`);
    c('pqc-template', `${ca} ${t.name}`, `ML-DSA template ${name} follows Microsoft's rules`, hard ? 'fail' : problems.length ? 'warn' : 'pass', hard ? 'medium' : 'low',
      problems.length ? `${name} (${algLabel(t.keyAlgorithm)}): ${problems.join('; ')}.` : `${name}: ${algLabel(t.keyAlgorithm)}, Purpose Signature, no encryption usages or EKUs, template version ${t.schemaVersion ?? '?'}.`,
      problems.length ? `In certtmpl.msc open ${name}: Request Handling > Purpose = Signature; Extensions > Key Usage without Key Encipherment / Key Agreement; Application Policies without EFS / Secure Email; Cryptography > Key Storage Provider, ML-DSA-87. Then republish (a change).` : 'Nothing to do.', REF.templates);
  }
  return checks;
}

function walkToRoot(node, hierarchy) {
  const by = new Map(hierarchy.map(n => [n.thumbprint, n]));
  let n = node;
  for (let i = 0; i < 10 && n?.parent && by.has(n.parent); i++) n = by.get(n.parent);
  return n;
}
