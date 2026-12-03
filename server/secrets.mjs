// Secrets inventory: every secret c360 can see, by NAME and LOCATION only, so any of them can be found and rotated.
// Never a value: collectors send names and metadata (vault, path, type, dates); this file only cleans and merges them.
//
// Sources:
//   secrets   (host, collectors/sources/secrets.ps1)  SecretManagement vaults on that computer (SecretStore ...) and
//             secret files (Docker secret files, the DPoD client config, ACME account keys, folders you list)
//   keyvault  (container, server/keyvault.mjs)        Azure Key Vault secrets, keys and certificates (list only)
//   entra     (container, server/entra.mjs)           Entra app client secrets, app and SAML certificates
//   awscloud  (container, server/aws.mjs)             AWS Secrets Manager secret names, customer-managed KMS keys
//   gcpcloud  (container, server/gcp.mjs)             Google Cloud Secret Manager secret names
const DAY = 24 * 60 * 60 * 1000;
export const STALE_DAYS = 365;
export const SECRET_KINDS = {
  'vault-secret': 'Vault secret', 'secret-file': 'Secret file',
  'keyvault-secret': 'Key Vault secret', 'keyvault-key': 'Key Vault key', 'keyvault-certificate': 'Key Vault certificate',
  'aws-secret': 'AWS Secrets Manager secret', 'aws-kms-key': 'AWS KMS key', 'gcp-secret': 'Google Secret Manager secret',
  'app-client-secret': 'Entra app client secret', 'app-certificate': 'Entra app certificate', 'saml-signing-certificate': 'Entra SAML signing certificate'
};
const HOST_KINDS = ['vault-secret', 'secret-file', 'keyvault-secret', 'keyvault-key', 'keyvault-certificate', 'aws-secret', 'aws-kms-key', 'gcp-secret'];
const STORE_TYPES = ['secretmanagement', 'file', 'azure-keyvault', 'aws-secretsmanager', 'aws-kms', 'gcp-secretmanager'];

const str = (v, n) => (v === null || v === undefined ? null : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n) || null);
const iso = v => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);

// One secret from a collector envelope (secrets[] of the secrets or keyvault collector), known fields only, bounded.
export function cleanSecret(s, host) {
  if (!s || typeof s !== 'object' || !HOST_KINDS.includes(s.kind)) return null;
  const name = str(s.name, 300), store = str(s.store, 300);
  if (!name || !store) return null;
  const out = {
    kind: s.kind, name, store,
    storeType: STORE_TYPES.includes(s.storeType) ? s.storeType : null,
    computer: str(s.computer, 100) || str(host, 100),
    tenant: str(s.tenant, 100),
    location: str(s.location, 600),
    valueType: str(s.valueType, 100),
    module: str(s.module, 100),
    vault: str(s.vault, 100),
    createdAt: iso(s.createdAt), updatedAt: iso(s.updatedAt), expiresAt: iso(s.expiresAt),
    enabled: typeof s.enabled === 'boolean' ? s.enabled : null,
    metadataKeys: Array.isArray(s.metadataKeys) ? s.metadataKeys.map(k => str(k, 60)).filter(Boolean).slice(0, 20) : [],
    copyOf: s.copyOf && typeof s.copyOf === 'object' && str(s.copyOf.name, 100) ? { vault: str(s.copyOf.vault, 100), name: str(s.copyOf.name, 100) } : null,
    note: str(s.note, 300)
  };
  out.id = `${out.kind}|${(out.tenant || out.computer || '').toLowerCase()}|${out.store.toLowerCase()}|${out.name.toLowerCase()}`;
  return out;
}

// How to rotate it, as plain steps. Specific for the secrets c360 itself uses; generic for everything else.
// site (renewal block of the container config): hostRepo = the c360 folder on the Docker host (default: current folder),
// scriptsDir = an optional folder of the site's own setup scripts (Register-C360EntraCollector.ps1).
export function rotateSteps(s, site = {}) {
  const repo = site.hostRepo || '.';
  const on = s.computer ? `On ${s.computer}` : 'On the computer that holds it';
  const onLow = s.computer ? `on ${s.computer}` : 'on the computer that holds it';
  const v = s.vault || 'the vault';
  switch (s.kind) {
    case 'vault-secret':
      if (s.name === 'luna-co-pin') return `Change the Crypto Officer password on the Luna partition (lunacm: role changepw -name co). 10 wrong logins lock the role, so copy it, do not type it. ${on}: Set-Secret -Vault ${v} -Name luna-co-pin, then run scripts\\Initialize-C360Host.ps1 -Apply and rebuild c360 so the Docker secret file gets the new value.`;
      if (s.name === 'f360-client-secret') return site.scriptsDir
        ? `${on}: pwsh -File "${site.scriptsDir}\\Register-C360EntraCollector.ps1" -Apply -NewSecret (makes a new 12-month client secret on app C360-Collector, stores it in vault ${v}, rebuilds c360). Then delete the old secret on the app in the Entra admin center.`
        : `Entra admin center > App registrations > the c360 collector app > Certificates & secrets > New client secret. ${on}: Set-Secret -Vault ${v} -Name f360-client-secret, then run scripts\\Initialize-C360Host.ps1 -Apply and rebuild c360 (docker compose up -d --build). Then delete the old secret on the app.`;
      if (s.name === 'c360-defender-secret') return `${on}: pwsh -File ${repo}\\tools\\Register-C360DefenderApp.ps1 -Apply -NewSecret (new 12-month client secret on app C360-Defender-LiveResponse, stored in vault ${v}). Check: tools\\Invoke-C360Defender.ps1 -Check. Then delete the old secret on the app in the Entra admin center.`;
      if (s.name === 'aws-c360-collector') return `Access key of the read-only IAM user c360-collector. ${on}: pwsh -File ${repo}\\tools\\Connect-C360Aws.ps1 -Apply -NewKey (makes a new key, stores it in vault ${v}, deletes the old one, restarts c360).`;
      if (s.name === 'gcp-c360-collector') return `Key of the read-only Google Cloud service account c360-collector. ${on}: pwsh -File ${repo}\\tools\\Connect-C360Gcp.ps1 -Apply -NewKey (makes a new key, stores it in vault ${v}, deletes the old ones, restarts c360).`;
      if (s.name === 'servicenow') return `Change the password in ServiceNow, then ${onLow}: Set-Secret -Vault ${v} -Name servicenow -Secret (Get-Credential) -Metadata @{ Url = 'https://<instance>.service-now.com' }.`;
      return `Change it at the system that issued it, then ${onLow}: Set-Secret -Vault ${v} -Name ${s.name}. Check: Get-SecretInfo -Vault ${v} -Name ${s.name}.`;
    case 'secret-file':
      if (s.copyOf) return `Copy of vault secret ${s.copyOf.name}${s.copyOf.vault ? ` (vault ${s.copyOf.vault})` : ''}: rotate that secret, then ${onLow} run scripts\\Initialize-C360Host.ps1 -Apply and rebuild c360 (docker compose up -d --build) to rewrite this file.`;
      if (/^(crystoki\.ini|chrystoki\.conf)$/i.test(s.name)) return 'Thales DPoD client secret: in the DPoD portal, create a new service client for the Luna service, download its bundle, replace this folder with it, then delete the old service client.';
      if (/^acct\.json$/i.test(s.name)) return `ACME account key (Posh-ACME). ${on}: Set-PAAccount -KeyRollover (in the Posh-ACME state that holds this file).`;
      return `Replace the file with the new value from the system that issued it (${onLow}).`;
    case 'keyvault-secret': return `Azure portal > Key vaults > ${s.store.replace(/^Key Vault /, '')} > Secrets > ${s.name} > New version, or: az keyvault secret set --vault-name ${s.store.replace(/^Key Vault /, '')} --name ${s.name} --file <file with the new value>. Then update whatever reads it.`;
    case 'keyvault-key': return `Azure portal > Key vaults > ${s.store.replace(/^Key Vault /, '')} > Keys > ${s.name} > Rotate now (or set a rotation policy), or: az keyvault key rotate --vault-name ${s.store.replace(/^Key Vault /, '')} --name ${s.name}.`;
    case 'keyvault-certificate': return `Azure portal > Key vaults > ${s.store.replace(/^Key Vault /, '')} > Certificates > ${s.name} > New version (or turn on auto-renew in its issuance policy).`;
    case 'aws-secret': return `AWS console > Secrets Manager (${s.vault || 'its region'}) > ${s.name} > Rotate secret now (or Configure rotation), or: aws secretsmanager rotate-secret --secret-id ${s.name} --region ${s.vault || '<region>'}. Without a rotation function: change it at the system that issued it, then aws secretsmanager put-secret-value --secret-id ${s.name} --secret-string file://<file>.`;
    case 'aws-kms-key': return `AWS console > Key Management Service (${s.vault || 'its region'}) > Customer managed keys > ${s.name} > Key rotation > Rotate now, or turn on automatic rotation: aws kms enable-key-rotation --key-id ${s.location || s.name}.`;
    case 'gcp-secret': return `Google Cloud console > Security > Secret Manager > ${s.name} > New version (then disable the old version once nothing reads it), or: gcloud secrets versions add ${s.name} --project ${s.tenant || '<project>'} --data-file=<file>.`;
    default: return null;
  }
}

function scopeOf(s) {
  if (!s.tenant) return s.computer;
  if (s.storeType === 'aws-secretsmanager' || s.storeType === 'aws-kms') return `AWS account ${s.tenant}`;
  if (s.storeType === 'gcp-secretmanager') return `Google Cloud project ${s.tenant}`;
  return `Azure tenant ${s.tenant}`;
}

function statusOf(expiresAt, now, expiringDays) {
  if (!expiresAt) return { status: 'unknown', daysLeft: null };
  const d = Math.floor((Date.parse(expiresAt) - now.getTime()) / DAY);
  return { daysLeft: d, status: d < 0 ? 'expired' : d <= expiringDays ? 'expiring' : 'ok' };
}

// One row per secret for the Secrets page: host and Key Vault secrets plus the Entra app credentials.
export function secretRows(hostSecrets, entraCredentials, now = new Date(), expiringDays = 30, site = {}) {
  const rows = [];
  for (const s of hostSecrets) {
    const changed = s.updatedAt || s.createdAt;
    rows.push({ ...s, ...statusOf(s.expiresAt, now, expiringDays), kindLabel: SECRET_KINDS[s.kind],
      where: s.store, scope: scopeOf(s),
      ageDays: changed ? Math.floor((now.getTime() - Date.parse(changed)) / DAY) : null,
      rotate: rotateSteps(s, site), manageUrl: null, sample: false });
  }
  for (const c of entraCredentials) {
    rows.push({ id: c.id, kind: c.type, kindLabel: SECRET_KINDS[c.type] || c.type, name: c.name || c.thumbprint || c.keyId || '(no name)',
      store: `Entra app ${c.app.name || c.app.appId || ''}`.trim(), where: `Entra app ${c.app.name || c.app.appId || ''}`.trim(), storeType: 'entra',
      scope: `Entra tenant ${c.tenant.name || c.tenant.domain || c.tenant.id || ''}`.trim(), computer: null, tenant: c.tenant.id,
      location: 'Microsoft Entra ID (app registrations)', status: c.status, daysLeft: c.daysLeft, expiresAt: c.expiresAt,
      createdAt: c.createdAt, updatedAt: c.createdAt, ageDays: c.createdAt ? Math.floor((now.getTime() - Date.parse(c.createdAt)) / DAY) : null,
      rotate: `Add a new ${c.type === 'app-client-secret' ? 'client secret' : 'certificate'} on the app in the Entra admin center, move whatever signs in with it to the new one, then delete this one.`,
      manageUrl: c.manageUrl, sample: c.sample || c.example, app: c.app, thumbprint: c.thumbprint, keyId: c.keyId });
  }
  const order = { expired: 0, expiring: 1, ok: 2, unknown: 3 };
  return rows.sort((a, b) => order[a.status] - order[b.status] || (a.expiresAt || '9').localeCompare(b.expiresAt || '9')
    || a.where.localeCompare(b.where) || a.name.localeCompare(b.name));
}

export function summarizeSecrets(rows) {
  const by = { expired: 0, expiring: 0, ok: 0, unknown: 0 };
  for (const r of rows) by[r.status]++;
  return { total: rows.length, ...by, stale: rows.filter(r => r.ageDays !== null && r.ageDays >= STALE_DAYS).length,
    places: new Set(rows.map(r => `${r.scope}|${r.where}`)).size,
    byKind: Object.fromEntries(Object.keys(SECRET_KINDS).map(k => [k, rows.filter(r => r.kind === k).length])) };
}
