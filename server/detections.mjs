// Detections: hunting rules for certificate, private key and app credential abuse, each mapped to MITRE ATT&CK.
// Five sources, all read-only:
//   defender   Microsoft Defender XDR advanced hunting (KQL) through Microsoft Graph POST /security/runHuntingQuery.
//              Included with Defender for Endpoint P2 / Microsoft 365 Defender: 30 days of data, no SIEM, no cost.
//              Needs the Graph application permission ThreatHunting.Read.All on the collector app.
//   entra      the Entra audit log (Graph GET /auditLogs/directoryAudits). Needs AuditLog.Read.All.
//   aws        AWS CloudTrail event history (LookupEvents, free, 90 days of management events) through the same
//              read-only IAM user as the AWS collector (server/aws.mjs). Needs cloudtrail:LookupEvents.
//   gcp        Google Cloud Admin Activity audit logs (Cloud Logging entries.list, free, always on) through the same
//              service account as the Google Cloud collector (server/gcp.mjs). Needs roles/logging.viewer.
//   inventory  c360's own inventory: no extra permission, works as soon as the collectors run.
// The detections collector runs in the container's schedule (like entra and keyvault) and writes one envelope
// (detections-<host>.json) with each rule's run result and its hits. People triage the hits on the Detections page:
// status, note, and "suppress similar" with a written reason (tuning). That state lives in data/tests/detections.json.
// Nothing here changes anything in Defender, Entra or on a computer. The "query" is a fixed list in this file; the
// page never sends KQL of its own.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { entraSettings } from './entra.mjs';
import { lookupCloudTrail, awsSettings, AWS_SETUP } from './aws.mjs';
import { readAuditLogs, gcpSettings, GCP_SETUP } from './gcp.mjs';

const ENVELOPE_SCHEMA = 'c360.envelope/1';
export const DETECTIONS_COLLECTOR = 'detections';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const ALERT_STATUSES = ['New', 'Investigating', 'False positive', 'Resolved'];
const GRAPH = 'https://graph.microsoft.com/v1.0';
export const PERMISSION = { defender: 'ThreatHunting.Read.All', entra: 'AuditLog.Read.All', aws: 'cloudtrail:LookupEvents', gcp: 'roles/logging.viewer' };
export const SETUP = { aws: AWS_SETUP, gcp: GCP_SETUP };
const GRANT_SCRIPT = 'tools/Grant-C360DetectionsAccess.ps1';
const DAY = 86400000;

// MITRE ATT&CK techniques the rules use: id -> name and tactic (Enterprise matrix).
export const TECHNIQUES = {
  'T1552.004': { name: 'Unsecured Credentials: Private Keys', tactic: 'Credential Access' },
  'T1649': { name: 'Steal or Forge Authentication Certificates', tactic: 'Credential Access' },
  'T1553.004': { name: 'Subvert Trust Controls: Install Root Certificate', tactic: 'Defense Evasion' },
  'T1105': { name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  'T1140': { name: 'Deobfuscate/Decode Files or Information', tactic: 'Defense Evasion' },
  'T1098.001': { name: 'Account Manipulation: Additional Cloud Credentials', tactic: 'Persistence' },
  'T1484.002': { name: 'Domain or Tenant Policy Modification: Trust Modification', tactic: 'Privilege Escalation' },
  'T1588.004': { name: 'Obtain Capabilities: Digital Certificates', tactic: 'Resource Development' },
  'T1587.003': { name: 'Develop Capabilities: Digital Certificates', tactic: 'Resource Development' },
  'T1078.004': { name: 'Valid Accounts: Cloud Accounts', tactic: 'Initial Access' },
  'T1098.003': { name: 'Account Manipulation: Additional Cloud Roles', tactic: 'Persistence' },
  'T1555.006': { name: 'Credentials from Password Stores: Cloud Secrets Management Stores', tactic: 'Credential Access' },
  'T1557': { name: 'Adversary-in-the-Middle', tactic: 'Credential Access' },
  'T1485': { name: 'Data Destruction', tactic: 'Impact' }
};
export const TACTIC_ORDER = ['Resource Development', 'Initial Access', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Command and Control', 'Impact'];

// Columns every Defender rule projects, so one mapper turns any row into a hit.
const PROJECT = '| project Timestamp, DeviceName, AccountName, FileName, FolderPath, CommandLine, RegistryKey, SHA256, ReportId';
const proc = `extend AccountName = AccountName, CommandLine = ProcessCommandLine, RegistryKey = ""`;

// The rules. KQL looks back 1 day; the collector runs hourly, so every event is seen many times and the hit id
// (rule + device + time + report id) keeps one alert per event.
export const RULES = [
  { id: 'D1', source: 'defender', severity: 'high', mitre: ['T1552.004'],
    title: 'Private key exported to a file',
    what: 'certutil -exportPFX or PowerShell Export-PfxCertificate wrote a certificate with its private key to a file. Whoever holds that file can impersonate the certificate until it is revoked.',
    falsePositives: 'A planned migration or backup by the PKI team. Check the account and the change ticket; a key exported from a server by a user account is the case to chase.',
    response: ['Find the .pfx file (FolderPath) and who could read it; delete it once the owner confirms.', 'If the export was not planned: revoke the certificate (Revocations page) and renew it with a non-exportable key (Renewals page).', 'Check the account that ran it for other suspicious activity on the device timeline in Defender.'],
    kql: `union
  (DeviceProcessEvents | where Timestamp > ago(1d) | where FileName =~ "certutil.exe" and ProcessCommandLine contains "exportpfx" | ${proc}),
  (DeviceEvents | where Timestamp > ago(1d) | where ActionType == "PowerShellCommand" and AdditionalFields contains "Export-PfxCertificate"
     | extend AccountName = InitiatingProcessAccountName, CommandLine = tostring(parse_json(AdditionalFields).Command), RegistryKey = "")
${PROJECT}
| take 200` },
  { id: 'D2', source: 'defender', severity: 'critical', mitre: ['T1649', 'T1552.004'],
    title: 'Certificate theft or forgery tool',
    what: 'A command line that names a known certificate attack tool or module: Mimikatz crypto::, Certify, Certipy, SharpDPAPI certificates, ForgeCert. These steal private keys or request certificates that log on as someone else.',
    falsePositives: 'An authorised penetration test. Confirm the test window and the tester\'s account before closing.',
    response: ['Isolate the device (Defender, or the emergency path in Remediation 360) while you investigate.', 'List certificates issued in the last day by your CAs to the account or device (Issued certificates review) and revoke any it requested.', 'Reset the account\'s password and revoke its sessions; the stolen certificate keeps working until it is revoked.'],
    kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where ProcessCommandLine has_any ("crypto::capi", "crypto::cng", "crypto::certificates", "certipy", "Certify.exe", "SharpDPAPI", "ForgeCert")
| ${proc}
${PROJECT}
| take 200` },
  { id: 'D3', source: 'defender', severity: 'high', mitre: ['T1553.004'],
    title: 'Root certificate added to a trust store',
    what: 'A new certificate under SystemCertificates\\Root or AuthRoot in the registry. A rogue root lets an attacker sign code, or intercept TLS, and have this computer trust it.',
    falsePositives: 'Windows updating its roots (svchost and TrustedInstaller are left out), software installers that add their own root, and Group Policy deploying your internal root. Suppress a known installer with a reason.',
    response: ['Read the certificate thumbprint from RegistryKey and look it up: is it one of your CAs or a known vendor?', 'If not: remove it (certutil -delstore Root <thumbprint>), find what added it (InitiatingProcess in Defender), and check other computers for the same thumbprint.'],
    kql: `DeviceRegistryEvents
| where Timestamp > ago(1d)
| where ActionType in ("RegistryKeyCreated", "RegistryValueSet")
| where RegistryKey has @"\\SystemCertificates\\Root\\Certificates\\" or RegistryKey has @"\\SystemCertificates\\AuthRoot\\Certificates\\"
| where InitiatingProcessFileName !in~ ("svchost.exe", "TrustedInstaller.exe", "TiWorker.exe")
| extend AccountName = InitiatingProcessAccountName, FileName = InitiatingProcessFileName, FolderPath = InitiatingProcessFolderPath, CommandLine = InitiatingProcessCommandLine, SHA256 = InitiatingProcessSHA256
${PROJECT}
| take 200` },
  { id: 'D4', source: 'defender', severity: 'medium', mitre: ['T1552.004'],
    title: 'Certificate key file written (.pfx, .p12, .pvk)',
    what: 'A file that usually holds a private key was created. On a server or in a user\'s Downloads folder it often means a key is being copied off the machine.',
    falsePositives: 'Certificate requests and renewals done by hand, and backup software. Suppress a known folder per device with a reason.',
    response: ['Check who owns the file and whether a password protects it.', 'If the key should not leave the machine: delete the file and renew the certificate with a non-exportable key.'],
    kql: `DeviceFileEvents
| where Timestamp > ago(1d)
| where ActionType == "FileCreated"
| where FileName endswith ".pfx" or FileName endswith ".p12" or FileName endswith ".pvk"
| extend AccountName = InitiatingProcessAccountName, CommandLine = InitiatingProcessCommandLine, RegistryKey = ""
${PROJECT}
| take 200` },
  { id: 'D5', source: 'defender', severity: 'high', mitre: ['T1105', 'T1140'],
    title: 'certutil used to download or decode a file',
    what: 'certutil -urlcache, -verifyctl or -decode: the certificate tool used as a downloader or to unpack an encoded payload, a common step after initial access.',
    falsePositives: 'Rare. Some admin scripts fetch CRLs with -urlcache; those name a CRL or .crt address.',
    response: ['Read CommandLine for the address and the output file; get the file\'s hash from Defender and check its reputation.', 'If it is not a CRL or CA certificate: isolate the device and collect an investigation package.'],
    kql: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("urlcache", "verifyctl", "-decode", "/decode")
| where not(ProcessCommandLine has_any (".crl", ".crt"))
| ${proc}
${PROJECT}
| take 200` },
  { id: 'E1', source: 'entra', severity: 'medium', mitre: ['T1098.001'],
    title: 'New secret or certificate on an Entra app or service principal',
    what: 'Someone added a client secret or certificate to an app registration or a service principal. With it they can sign in as that app, with all its API permissions, and it survives a password reset of any user.',
    falsePositives: 'Planned rotation before a secret expires (Secrets page shows which are due). A credential on a service principal (not the app registration) is unusual and rated high.',
    response: ['Ask the app owner whether they rotated it; match the time to a change ticket.', 'If not planned: delete the new credential in Entra (App registrations > Certificates & secrets), review the app\'s sign-ins for the last day, and check what the initiating account did.'],
    audit: /certificates and secrets management|add service principal credentials|update service principal.*credential/i },
  { id: 'E2', source: 'entra', severity: 'high', mitre: ['T1484.002'],
    title: 'Domain federation or authentication changed',
    what: 'A domain was switched to federated, or its federation settings (including the token-signing certificate) were changed. An attacker who controls the token-signing certificate can sign in as anyone in that domain.',
    falsePositives: 'A planned move to or from AD FS or another identity provider. These are rare and always have a change ticket.',
    response: ['Confirm the change with the identity team.', 'If not planned: set the domain back to managed, revoke all sessions for its users, and review recent sign-ins that came through federation.'],
    audit: /set domain authentication|set federation settings on domain/i },
  { id: 'A1', source: 'aws', severity: 'medium', mitre: ['T1555.006'],
    title: 'AWS secret value read by a person',
    what: 'Secrets Manager GetSecretValue (or BatchGetSecretValue) called by an IAM user, the root user or an IAM Identity Center sign-in, not by an application role. People rarely need to read a secret value; an attacker with stolen keys reads them all.',
    falsePositives: 'An administrator checking a value during setup or an incident. Applications normally use roles, so a person reading a secret should be rare and explainable.',
    response: ['Ask the person (Actor) why they read it, and match the time to a change ticket.', 'If nobody can explain it: rotate the secret (Secrets page shows how), disable the access key or sign-in that read it, and look at what else that identity did in CloudTrail Event history.'],
    events: ['GetSecretValue', 'BatchGetSecretValue'] },
  { id: 'A2', source: 'aws', severity: 'high', mitre: ['T1098.001'],
    title: 'New AWS access key or signing certificate for an IAM user',
    what: 'IAM CreateAccessKey, UploadSigningCertificate or CreateServiceSpecificCredential: a new long-lived credential for an IAM user. With it, someone can call AWS as that user from anywhere, and it survives a password reset.',
    falsePositives: 'Planned key rotation (c360\'s own setup script makes the c360-collector key; suppress that user with a reason).',
    response: ['Check who created it (Actor) and for which user (On).', 'If not planned: deactivate the new key in IAM > Users > Security credentials, then review CloudTrail for calls made with it.'],
    events: ['CreateAccessKey', 'UploadSigningCertificate', 'CreateServiceSpecificCredential'], global: true },
  { id: 'A3', source: 'aws', severity: 'high', mitre: ['T1485'],
    title: 'AWS KMS key scheduled for deletion or disabled, or secret deleted',
    what: 'KMS ScheduleKeyDeletion or DisableKey, or Secrets Manager DeleteSecret. Deleting a KMS key makes everything encrypted with it unreadable for good; attackers use this to destroy data or for ransom.',
    falsePositives: 'Planned clean-up of an unused key or secret. Both have a waiting period, so there is time to cancel.',
    response: ['Confirm with the owner. If not planned: cancel it now (KMS > the key > Cancel key deletion, then Enable; or restore the secret with RestoreSecret).', 'Find how the actor got the permission and remove it.'],
    events: ['ScheduleKeyDeletion', 'DisableKey', 'DeleteSecret'] },
  { id: 'A4', source: 'aws', severity: 'high', mitre: ['T1552.004', 'T1649'],
    title: 'ACM certificate exported with its private key',
    what: 'ACM ExportCertificate: the private key of an ACM certificate left AWS (only exportable and private CA certificates allow this). Whoever holds the file can impersonate the certificate until it is revoked.',
    falsePositives: 'Installing the certificate on a server outside AWS on purpose. Check the change ticket.',
    response: ['Ask the actor where the key went.', 'If not planned: revoke the certificate, issue a new one, and remove acm:ExportCertificate from the identity that used it.'],
    events: ['ExportCertificate'] },
  { id: 'A5', source: 'aws', severity: 'high', mitre: ['T1078.004'],
    title: 'AWS root user sign-in, or console sign-in without MFA',
    what: 'A successful AWS console sign-in as the root user (high), or by an IAM user without MFA (medium). The root user can do anything, including closing the account; daily work should use other identities.',
    falsePositives: 'The account owner doing a root-only task (billing, account settings), such as the one-time c360 setup. Resolve with a note saying which task.',
    response: ['Confirm the sign-in with the account owner (source IP in the evidence).', 'If it was not them: change the root password, check its MFA device and access keys (there should be none), and review CloudTrail for what happened after the sign-in.'],
    events: ['ConsoleLogin'], global: true },
  { id: 'G1', source: 'gcp', severity: 'high', mitre: ['T1098.001'],
    title: 'Google Cloud service account key created or uploaded',
    what: 'A new key for a service account. A key lets anyone holding the JSON file act as that service account from anywhere, with no expiry by default.',
    falsePositives: 'c360\'s own setup script makes the c360-collector key; suppress that service account with a reason. Other keys should be rare: prefer workload identity.',
    response: ['Check who made it (By) and for which service account (On).', 'If not planned: delete the key (IAM > Service accounts > Keys) and review what the service account did since.'],
    methods: ['google.iam.admin.v1.CreateServiceAccountKey', 'google.iam.admin.v1.UploadServiceAccountKey'] },
  { id: 'G2', source: 'gcp', severity: 'high', mitre: ['T1098.003'],
    title: 'Google Cloud powerful role or secret access granted',
    what: 'An IAM policy change that adds Owner, Editor, IAM admin, service account key or token roles, or Secret Manager admin or accessor, on the project or a service account, or any grant on a single secret.',
    falsePositives: 'Planned access changes. Check the member and the role in the evidence against a ticket.',
    response: ['Read Member and Role in the evidence.', 'If not planned: remove the binding (IAM page, or the secret\'s Permissions tab) and review what the member did since.'],
    methods: ['SetIamPolicy', 'google.iam.admin.v1.SetIAMPolicy', 'google.cloud.secretmanager.v1.SecretManagerService.SetIamPolicy'] },
  { id: 'G3', source: 'gcp', severity: 'medium', mitre: ['T1485'],
    title: 'Google Cloud secret deleted or secret version destroyed',
    what: 'Secret Manager DeleteSecret, DestroySecretVersion or DisableSecretVersion. Whatever reads that secret stops working; destroyed versions cannot be brought back.',
    falsePositives: 'Planned clean-up after a rotation.',
    response: ['Confirm with the owner.', 'If not planned: re-enable the version (a disabled one can be enabled again), create a new version from the source system, and remove the actor\'s Secret Manager admin rights.'],
    methods: ['google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret', 'google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion', 'google.cloud.secretmanager.v1.SecretManagerService.DisableSecretVersion'] },
  { id: 'G4', source: 'gcp', severity: 'medium', mitre: ['T1557', 'T1587.003'],
    title: 'Google Cloud load balancer certificate added or swapped',
    what: 'A certificate was created or deleted in Certificate Manager, a certificate map entry changed, or a load balancer proxy got different SSL certificates. Swapping the certificate on a public load balancer is a way to intercept traffic.',
    falsePositives: 'Planned renewals of self-managed certificates. Google-managed certificates renew without these calls.',
    response: ['Open the certificate on the Inventory page and check its issuer and names.', 'If not planned: put the previous certificate back on the proxy or map entry, and review who has Certificate Manager or Compute admin rights.'],
    methods: ['google.cloud.certificatemanager.v1.CertificateManager.CreateCertificate', 'google.cloud.certificatemanager.v1.CertificateManager.DeleteCertificate',
      'google.cloud.certificatemanager.v1.CertificateManager.CreateCertificateMapEntry', 'google.cloud.certificatemanager.v1.CertificateManager.UpdateCertificateMapEntry',
      'v1.compute.sslCertificates.insert', 'v1.compute.targetHttpsProxies.setSslCertificates', 'v1.compute.targetSslProxies.setSslCertificates'] },
  { id: 'I1', source: 'inventory', severity: 'high', mitre: ['T1588.004', 'T1587.003'],
    title: 'Public certificate for your domain that nobody accounts for',
    what: 'Certificate Transparency shows a live public certificate for one of your domains that no collector finds installed, or that a CA you do not use issued. It can be a forgotten service, or someone who got a certificate for your name to phish or intercept.',
    falsePositives: 'A SaaS provider or CDN that issues certificates for your domain on your behalf. Add its CA to the expected issuers, or suppress with a reason.',
    response: ['Open the certificate on Discovery and read the issuer and names.', 'Ask the domain owners who requested it. If nobody did: ask the CA to revoke it (each CA has a problem-report address) and check DNS CAA records.'] },
  { id: 'I2', source: 'inventory', severity: 'medium', mitre: ['T1098.001'],
    title: 'Entra app credential created in the last 7 days',
    what: 'The Entra collector found a secret or certificate created on an app registration in the last 7 days. This is the fallback for rule E1 while the audit log permission is not granted; it hides itself once E1 runs.',
    falsePositives: 'Planned rotation.',
    response: ['Ask the app owner whether they added it; if not, delete it in Entra and review the app\'s sign-ins.'] }
];
const RULE_BY_ID = Object.fromEntries(RULES.map(r => [r.id, r]));

// ---- helpers ----
const str = (v, n = 500) => (v === null || v === undefined ? '' : String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n));
const iso = v => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);
const hash = (...parts) => createHash('sha256').update(parts.map(p => String(p ?? '')).join('|')).digest('hex').slice(0, 24);
function tokenRoles(token) {
  try { const r = JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8')).roles; return Array.isArray(r) ? r : []; } catch { return []; }
}

// One Defender result row -> one hit (known columns only, bounded).
export function hitFromRow(rule, row) {
  const at = iso(row.Timestamp);
  if (!at) return null;
  const device = str(row.DeviceName, 200), account = str(row.AccountName, 200);
  const evidence = Object.fromEntries([['Time', at], ['Device', device], ['Account', account], ['File', str(row.FileName, 260)], ['Folder', str(row.FolderPath, 500)],
    ['Command line', str(row.CommandLine, 1000)], ['Registry key', str(row.RegistryKey, 500)], ['SHA-256', /^[0-9a-f]{64}$/i.test(row.SHA256 || '') ? row.SHA256.toLowerCase() : ''],
    ['Defender report id', str(row.ReportId, 40)]].filter(([, v]) => v));
  return { id: hash(rule.id, device, at, row.ReportId, row.CommandLine, row.RegistryKey, row.FolderPath), ruleId: rule.id, at,
    entity: { kind: 'device', name: device || '(unknown device)' }, actor: account || null,
    summary: str(row.CommandLine || row.RegistryKey || `${row.FolderPath || ''}${row.FileName ? `\\${row.FileName}` : ''}`, 300), evidence };
}

// One Entra directoryAudit entry -> a hit for the first entra rule whose pattern matches its activity.
export function hitFromAudit(entry) {
  const activity = str(entry?.activityDisplayName, 200);
  const rule = RULES.find(r => r.source === 'entra' && r.audit.test(activity));
  const at = iso(entry?.activityDateTime);
  if (!rule || !at || entry.result === 'failure') return null;
  const by = entry.initiatedBy?.user?.userPrincipalName || entry.initiatedBy?.app?.displayName || entry.initiatedBy?.app?.servicePrincipalName || '';
  const target = (entry.targetResources || [])[0] || {};
  const sp = /service principal/i.test(activity) || target.type === 'ServicePrincipal';
  const name = str(target.displayName || target.userPrincipalName || target.id, 300) || '(unknown)';
  return { id: hash(rule.id, entry.id || '', at, name), ruleId: rule.id, at, severity: rule.id === 'E1' && sp ? 'high' : undefined,
    entity: { kind: rule.id === 'E2' ? 'domain' : 'app', name }, actor: str(by, 200) || null, summary: `${activity}: ${name}`,
    evidence: Object.fromEntries([['Time', at], ['Activity', activity], ['Target', name], ['Target type', str(target.type, 60)], ['Initiated by', str(by, 200)],
      ['Correlation id', str(entry.correlationId, 60)], ['Audit id', str(entry.id, 100)]].filter(([, v]) => v)) };
}

// One CloudTrail event (server/aws.mjs lookupCloudTrail) -> a hit for the aws rule that names its event, or null when
// the rule's condition does not hold (an application role reading a secret, a failed call, a sign-in with MFA).
const tail = v => String(v || '').split(/[/:]/).filter(Boolean).pop() || '';
export function hitFromCloudTrail(evt) {
  const rule = RULES.find(r => r.source === 'aws' && r.events.includes(evt?.name));
  const at = iso(evt?.at);
  if (!rule || !at) return null;
  const d = evt.detail && typeof evt.detail === 'object' ? evt.detail : {};
  const ui = d.userIdentity || {}, rp = d.requestParameters || {};
  const issuer = ui.sessionContext?.sessionIssuer?.userName || '';
  const actor = str(ui.type === 'Root' ? 'root user' : ui.userName || (issuer ? `${issuer}${ui.principalId?.includes(':') ? ` (${ui.principalId.split(':').pop()})` : ''}` : '') || evt.username || ui.arn, 200);
  let severity, entity;
  if (d.errorCode && rule.id !== 'A1') return null;     // failed calls changed nothing
  if (rule.id === 'A1') {
    const person = ui.type === 'IAMUser' || ui.type === 'Root' || /^AWSReservedSSO_/.test(issuer);
    if (!person) return null;
    entity = { kind: 'secret', name: str(tail(rp.secretId) || (Array.isArray(rp.secretIdList) ? rp.secretIdList.map(tail).join(', ') : '') || '(several secrets)', 300) };
  } else if (rule.id === 'A2') {
    entity = { kind: 'iam-user', name: str(rp.userName || ui.userName || '(caller)', 200) };
  } else if (rule.id === 'A3') {
    entity = evt.name === 'DeleteSecret' ? { kind: 'secret', name: str(tail(rp.secretId), 300) || '(unknown secret)' } : { kind: 'kms-key', name: str(tail(rp.keyId), 300) || '(unknown key)' };
  } else if (rule.id === 'A4') {
    entity = { kind: 'certificate', name: str(tail(rp.certificateArn), 300) || '(unknown certificate)' };
  } else if (rule.id === 'A5') {
    if (d.responseElements?.ConsoleLogin !== 'Success') return null;
    if (ui.type === 'Root') severity = 'high';
    else if (d.additionalEventData?.MFAUsed === 'No') severity = 'medium';
    else return null;
    entity = { kind: 'aws-account', name: str(d.recipientAccountId || ui.accountId, 40) || '(account)' };
  }
  return { id: hash(rule.id, evt.id, at), ruleId: rule.id, at, severity, entity, actor: actor || null,
    summary: str(`${evt.name}${d.errorCode ? ` (${d.errorCode})` : ''} on ${entity.name} by ${actor || 'unknown'} in ${evt.region}`, 300),
    evidence: Object.fromEntries([['Time', at], ['Event', evt.name], ['Event source', evt.source], ['Region', evt.region], ['Identity type', str(ui.type, 40)],
      ['Identity', str(ui.arn, 300)], ['Access key id', str(evt.accessKeyId || ui.accessKeyId, 40)], ['Source IP', str(d.sourceIPAddress, 60)],
      ['User agent', str(d.userAgent, 200)], ['Error', str(d.errorCode, 100)], ['MFA used', str(d.additionalEventData?.MFAUsed, 10)], ['CloudTrail event id', str(evt.id, 80)]].filter(([, v]) => v)) };
}

// One Admin Activity audit log entry (server/gcp.mjs readAuditLogs) -> a hit for the gcp rule that names its method.
const RISKY_ROLES = /^roles\/(owner|editor|resourcemanager\.projectIamAdmin|iam\.securityAdmin|iam\.serviceAccountKeyAdmin|iam\.serviceAccountTokenCreator|iam\.serviceAccountUser|iam\.workloadIdentityUser|secretmanager\.admin|secretmanager\.secretAccessor)$/;
export function hitFromAuditEntry(entry) {
  const p = entry?.protoPayload || {};
  const rule = RULES.find(r => r.source === 'gcp' && r.methods.includes(p.methodName));
  const at = iso(entry?.timestamp);
  if (!rule || !at || (p.status?.code && p.status.code !== 0)) return null;
  const deltas = (p.serviceData?.policyDelta?.bindingDeltas || p.metadata?.datasetChange?.bindingDeltas || []).filter(b => b?.action === 'ADD');
  let added = deltas;
  if (rule.id === 'G2') {
    const onSecret = /secretmanager/.test(p.methodName);
    added = onSecret ? deltas : deltas.filter(b => RISKY_ROLES.test(String(b.role || '')));
    if (!added.length && !(onSecret && !deltas.length)) return null;
  }
  const by = str(p.authenticationInfo?.principalEmail, 200);
  const name = str(tail(p.resourceName) || entry.project, 300) || '(unknown)';
  const kind = /serviceAccounts/.test(p.resourceName || '') ? 'service-account' : /secrets/.test(p.resourceName || '') ? 'secret' : /certificate|sslCertificates|Proxies/i.test(p.resourceName || '') ? 'certificate' : 'project';
  const grants = added.map(b => `${b.member} ${b.role}`).join('; ');
  return { id: hash(rule.id, entry.operation?.id || entry.insertId, at), ruleId: rule.id, at, entity: { kind, name }, actor: by || null,
    summary: str(`${tail(p.methodName)} on ${name}${grants ? `: ${grants}` : ''}${by ? ` by ${by}` : ''}`, 300),
    evidence: Object.fromEntries([['Time', at], ['Project', str(entry.project, 60)], ['Method', str(p.methodName, 200)], ['Service', str(p.serviceName, 100)],
      ['Resource', str(p.resourceName, 400)], ['By', by], ['Caller IP', str(p.requestMetadata?.callerIp, 60)], ['Granted', str(grants, 600)],
      ['Log entry id', str(entry.insertId, 100)]].filter(([, v]) => v)) };
}

// ---- the collector ----
async function graphToken(fetchImpl, s) {
  const res = await fetchImpl(`https://login.microsoftonline.com/${encodeURIComponent(s.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: s.clientId, client_secret: s.clientSecret, scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials' }) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`sign-in for Microsoft Graph failed: HTTP ${res.status} ${str(body.error, 100)} ${str(String(body.error_description || '').split('\n')[0], 200)}`.trim());
  return body.access_token;
}
async function graphCall(fetchImpl, token, url, init = {}) {
  const res = await fetchImpl(url, { ...init, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(init.headers || {}) } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = new Error(`HTTP ${res.status}${body?.error?.message ? `: ${str(body.error.message, 300)}` : ''}`);
    e.status = res.status;
    throw e;
  }
  return body;
}

export async function collectDetections({ env = process.env, now = () => new Date(), fetchImpl = fetch, sleep, host = env.C360_HOST || 'c360-host' } = {}) {
  const ranAt = now().toISOString();
  const envelope = { schema: ENVELOPE_SCHEMA, collector: DETECTIONS_COLLECTOR, host, collectedAt: ranAt, certificates: [], keys: [], errors: [],
    detections: { runs: [], hits: [] } };
  const run = (rule, fields) => envelope.detections.runs.push({ ruleId: rule.id, ranAt, ...fields });
  await microsoftRules({ env, now, fetchImpl, envelope, run });
  await awsRules({ env, now, fetchImpl, sleep, envelope, run });
  await gcpRules({ env, now, fetchImpl, envelope, run });
  return envelope;
}

async function microsoftRules({ env, now, fetchImpl, envelope, run }) {
  const cloud = RULES.filter(r => r.source === 'defender' || r.source === 'entra');
  const s = entraSettings(env);
  if (s.mode === 'sample') { for (const r of cloud) run(r, { state: 'off', message: 'No tenant set (F360_TENANT_ID): the Microsoft rules do not run.' }); return; }
  if (s.mode !== 'secret' && s.mode !== 'token') {
    envelope.errors.push(`Detections need the collector app's sign-in: ${s.problems.join('; ')}`);
    for (const r of cloud) run(r, { state: 'error', message: 'The collector app sign-in is incomplete (see Collectors).' });
    return;
  }
  const scrub = m => (s.clientSecret ? String(m).split(s.clientSecret).join('***') : String(m));
  let token;
  try { token = s.mode === 'token' ? s.token : await graphToken(fetchImpl, s); }
  catch (err) { envelope.errors.push(scrub(err.message)); for (const r of cloud) run(r, { state: 'error', message: 'Sign-in to Microsoft Graph failed (see Collectors).' }); return; }
  const roles = tokenRoles(token);
  const need = src => `The collector app does not have the Graph permission ${PERMISSION[src]} yet. Grant it with ${GRANT_SCRIPT} -Apply on the Docker host.`;
  // Defender advanced hunting, one query per rule.
  for (const rule of cloud.filter(r => r.source === 'defender')) {
    if (s.mode === 'secret' && !roles.includes(PERMISSION.defender)) { run(rule, { state: 'permission', message: need('defender') }); continue; }
    try {
      const body = await graphCall(fetchImpl, token, `${GRAPH}/security/runHuntingQuery`, { method: 'POST', body: JSON.stringify({ Query: rule.kql }) });
      const rows = Array.isArray(body.results) ? body.results : [];
      const hits = rows.map(row => hitFromRow(rule, row)).filter(Boolean);
      envelope.detections.hits.push(...hits);
      run(rule, { state: 'ok', rows: rows.length, hits: hits.length });
    } catch (err) {
      const msg = err.status === 403 ? need('defender') : err.status === 400 ? `Defender refused the query: ${scrub(err.message)}` : scrub(err.message);
      run(rule, { state: err.status === 403 ? 'permission' : 'error', message: msg.slice(0, 500) });
    }
  }
  // Entra audit log, last day, application and directory management only; the rules sort the entries.
  const entraRules = cloud.filter(r => r.source === 'entra');
  if (s.mode === 'secret' && !roles.includes(PERMISSION.entra)) { for (const r of entraRules) run(r, { state: 'permission', message: need('entra') }); return; }
  try {
    const since = new Date(now().getTime() - DAY).toISOString();
    const filter = `activityDateTime ge ${since} and (category eq 'ApplicationManagement' or category eq 'DirectoryManagement')`;
    let url = `${GRAPH}/auditLogs/directoryAudits?$filter=${encodeURIComponent(filter)}&$top=500`;
    const entries = [];
    for (let page = 0; url && page < 10; page++) {
      const body = await graphCall(fetchImpl, token, url);
      entries.push(...(Array.isArray(body.value) ? body.value : []));
      const next = body['@odata.nextLink'];
      url = typeof next === 'string' && next.startsWith(`${GRAPH}/auditLogs/`) ? next : null;
    }
    const hits = entries.map(hitFromAudit).filter(Boolean);
    envelope.detections.hits.push(...hits);
    for (const r of entraRules) run(r, { state: 'ok', rows: entries.length, hits: hits.filter(h => h.ruleId === r.id).length });
  } catch (err) {
    const msg = err.status === 403 ? need('entra') : scrub(err.message);
    for (const r of entraRules) run(r, { state: err.status === 403 ? 'permission' : 'error', message: msg.slice(0, 500) });
  }
}

// AWS CloudTrail event history: one lookup per event name the rules use, last day.
async function awsRules({ env, now, fetchImpl, sleep, envelope, run }) {
  const rules = RULES.filter(r => r.source === 'aws');
  const s = awsSettings(env);
  if (s.mode === 'off') { for (const r of rules) run(r, { state: 'off', message: `AWS is not connected (no C360_AWS_REGIONS). Connect it with ${AWS_SETUP} -Apply on the Docker host.` }); return; }
  if (s.mode !== 'key') { for (const r of rules) run(r, { state: 'error', message: `AWS sign-in is incomplete: ${s.problems.join('; ')}` }); return; }
  const r = await lookupCloudTrail({ env, now, fetchImpl, ...(sleep ? { sleep } : {}), hours: 24,
    regional: [...new Set(rules.filter(x => !x.global).flatMap(x => x.events))], global: [...new Set(rules.filter(x => x.global).flatMap(x => x.events))] });
  if (r.blocked) { for (const x of rules) run(x, { state: 'off', message: 'CloudTrail event history is turned off for this AWS account by an organization service control policy (on the AWS Free plan some services stay off until you upgrade the plan).' }); return; }
  if (r.errors.length) envelope.errors.push(...r.errors.map(e => `CloudTrail: ${e}`));
  if (r.denied) { for (const x of rules) run(x, { state: 'permission', message: `The c360-collector IAM user cannot call ${PERMISSION.aws}. Run ${AWS_SETUP} -Apply on the Docker host.` }); return; }
  const hits = r.events.map(hitFromCloudTrail).filter(Boolean);
  envelope.detections.hits.push(...hits);
  for (const x of rules) {
    const rows = r.events.filter(e => x.events.includes(e.name)).length;
    run(x, r.errors.length && !r.events.length ? { state: 'error', message: r.errors[0].slice(0, 500) } : { state: 'ok', rows, hits: hits.filter(h => h.ruleId === x.id).length });
  }
}

// Google Cloud Admin Activity audit logs: one filtered read per project, last day.
async function gcpRules({ env, now, fetchImpl, envelope, run }) {
  const rules = RULES.filter(r => r.source === 'gcp');
  const s = gcpSettings(env);
  if (s.mode === 'off') { for (const r of rules) run(r, { state: 'off', message: `Google Cloud is not connected (no service account key). Connect it with ${GCP_SETUP} -Apply on the Docker host.` }); return; }
  if (s.mode !== 'key') { for (const r of rules) run(r, { state: 'error', message: `Google Cloud sign-in is incomplete: ${s.problems.join('; ')}` }); return; }
  const r = await readAuditLogs({ env, now, fetchImpl, hours: 24, methods: [...new Set(rules.flatMap(x => x.methods))] });
  if (r.errors.length) envelope.errors.push(...r.errors.map(e => `Cloud Audit Logs: ${e}`));
  if (r.denied && !r.entries.length) { for (const x of rules) run(x, { state: 'permission', message: `The c360 service account cannot read audit logs (${PERMISSION.gcp}). Run ${GCP_SETUP} -Apply on the Docker host.` }); return; }
  const hits = r.entries.map(hitFromAuditEntry).filter(Boolean);
  envelope.detections.hits.push(...hits);
  for (const x of rules) {
    const rows = r.entries.filter(e => x.methods.includes(e.protoPayload?.methodName)).length;
    run(x, r.errors.length && !r.entries.length ? { state: 'error', message: r.errors[0].slice(0, 500) } : { state: 'ok', rows, hits: hits.filter(h => h.ruleId === x.id).length });
  }
}

// ---- rules on c360's own inventory (run when the inventory is built) ----
export function inventoryHits(inv, now = new Date(), { e1Running = false } = {}) {
  const hits = [];
  const at = inv?.generatedAt || now.toISOString();
  for (const c of inv?.certificates || []) {
    if (!c.shadow?.length || c.daysRemaining < 0 || c.status === 'Revoked') continue;
    const name = c.commonName || c.subject || c.id;
    hits.push({ id: hash('I1', c.id), ruleId: 'I1', at: iso(c.notBefore) || at, entity: { kind: 'certificate', name }, actor: c.issuer || null,
      summary: `${name}: ${c.shadow.join('; ')}`.slice(0, 300),
      evidence: Object.fromEntries([['Certificate', name], ['DNS names', (c.dnsNames || []).slice(0, 10).join(', ')], ['Issuer', c.issuer], ['Valid from', c.notBefore], ['Expires', c.notAfter],
        ['Why', c.shadow.join('; ')], ['SHA-256', c.sha256], ['c360 id', c.id]].filter(([, v]) => v)) });
  }
  if (!e1Running) {
    for (const c of inv?.entraCredentials || []) {
      if (c.sample || !c.createdAt || now.getTime() - Date.parse(c.createdAt) > 7 * DAY || Date.parse(c.createdAt) > now.getTime() + DAY) continue;
      const app = c.app?.name || c.app?.appId || '(unknown app)';
      hits.push({ id: hash('I2', c.id), ruleId: 'I2', at: c.createdAt, entity: { kind: 'app', name: app }, actor: null,
        summary: `${c.type} "${c.name || c.keyId || ''}" created on ${app}`,
        evidence: Object.fromEntries([['App', app], ['App id', c.app?.appId], ['Credential', c.name], ['Type', c.type], ['Created', c.createdAt], ['Expires', c.expiresAt], ['Key id', c.keyId]].filter(([, v]) => v)) });
    }
  }
  return hits;
}

// The detections envelope from the inbox, validated and bounded (the newest one wins).
export function cleanDetections(envelopes) {
  const list = (envelopes || []).filter(e => e?.collector === DETECTIONS_COLLECTOR && e.detections && typeof e.detections === 'object')
    .sort((a, b) => Date.parse(b.collectedAt) - Date.parse(a.collectedAt));
  const e = list[0];
  if (!e) return null;
  const runs = (Array.isArray(e.detections.runs) ? e.detections.runs : []).filter(r => RULE_BY_ID[r?.ruleId])
    .map(r => ({ ruleId: r.ruleId, ranAt: iso(r.ranAt), state: ['ok', 'permission', 'error', 'off'].includes(r.state) ? r.state : 'error',
      rows: Number.isFinite(r.rows) ? r.rows : null, hits: Number.isFinite(r.hits) ? r.hits : null, message: str(r.message, 500) || null }));
  const hits = (Array.isArray(e.detections.hits) ? e.detections.hits : []).slice(0, 5000).filter(h => RULE_BY_ID[h?.ruleId] && /^[0-9a-f]{24}$/.test(h.id) && iso(h.at))
    .map(h => ({ id: h.id, ruleId: h.ruleId, at: iso(h.at), severity: SEVERITIES.includes(h.severity) ? h.severity : undefined,
      entity: { kind: str(h.entity?.kind, 20) || 'device', name: str(h.entity?.name, 300) || '(unknown)' }, actor: str(h.actor, 200) || null, summary: str(h.summary, 300),
      evidence: Object.fromEntries(Object.entries(h.evidence && typeof h.evidence === 'object' ? h.evidence : {}).slice(0, 20).map(([k, v]) => [str(k, 40), str(v, 1000)])) }));
  return { host: e.host, collectedAt: e.collectedAt, runs, hits, sample: e.sample === true };
}

// ---- triage state: alert status and notes, suppressions ----
const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
function writeJson(file, value) { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(`${file}.tmp`, JSON.stringify(value)); renameSync(`${file}.tmp`, file); }
function fail(message, status = 400) { const e = new Error(message); e.status = status; return e; }
const KEEP_DAYS = 90, MAX_ALERTS = 3000;

export function suppressionMatches(s, alert, now = new Date()) {
  return s.ruleId === alert.ruleId && s.entity === alert.entity.name && (!s.until || Date.parse(s.until) > now.getTime());
}

export function createDetectionStore(dir, { now = () => new Date() } = {}) {
  const file = path.join(dir, 'detections.json');
  let state = readJson(file) || { alerts: {}, suppressions: [] };
  state.alerts ||= {}; state.suppressions ||= [];
  const save = () => writeJson(file, state);
  return {
    file,
    // New hits become alerts (status New); hits already known keep their triage. Old closed alerts age out.
    sync(hits) {
      let changed = false;
      const t = now();
      for (const h of hits) {
        const cur = state.alerts[h.id];
        if (!cur) { state.alerts[h.id] = { ...h, firstSeen: t.toISOString(), lastSeen: t.toISOString(), status: 'New', note: '', history: [] }; changed = true; }
        else if (t.getTime() - Date.parse(cur.lastSeen) > 3600_000) { state.alerts[h.id] = { ...cur, lastSeen: t.toISOString() }; changed = true; }
      }
      const cutoff = t.getTime() - KEEP_DAYS * DAY;
      for (const [id, a] of Object.entries(state.alerts)) if (Date.parse(a.at) < cutoff && a.status !== 'New' && a.status !== 'Investigating') { delete state.alerts[id]; changed = true; }
      const ids = Object.keys(state.alerts);
      if (ids.length > MAX_ALERTS) { ids.sort((a, b) => Date.parse(state.alerts[a].at) - Date.parse(state.alerts[b].at)).slice(0, ids.length - MAX_ALERTS).forEach(id => delete state.alerts[id]); changed = true; }
      if (changed) save();
    },
    update(id, body, who) {
      const a = state.alerts[id];
      if (!a) throw fail('no such alert', 404);
      const status = body.status === undefined ? a.status : String(body.status);
      if (!ALERT_STATUSES.includes(status)) throw fail(`status must be one of ${ALERT_STATUSES.join(', ')}`);
      const note = body.note === undefined ? a.note : str(body.note, 1000);
      if ((status === 'False positive' || status === 'Resolved') && !note) throw fail(`${status} needs a note: what you checked and what you found`);
      if (status === a.status && note === a.note) return a;
      state.alerts[id] = { ...a, status, note, history: [...a.history, { at: now().toISOString(), by: str(who, 200), status, note }].slice(-50) };
      save();
      return state.alerts[id];
    },
    suppress(body, who) {
      const a = state.alerts[String(body.alertId || '')];
      if (!a) throw fail('no such alert', 404);
      const reason = str(body.reason, 500);
      if (reason.length < 10) throw fail('A suppression needs a reason (at least 10 characters): why this is expected and who said so');
      const days = body.days === undefined || body.days === null || body.days === '' ? 90 : Number(body.days);
      if (!Number.isInteger(days) || days < 1 || days > 365) throw fail('days must be a whole number from 1 to 365');
      const s = { id: hash('sup', a.ruleId, a.entity.name, now().toISOString()), ruleId: a.ruleId, entity: a.entity.name, reason, by: str(who, 200),
        at: now().toISOString(), until: new Date(now().getTime() + days * DAY).toISOString(), fromAlert: a.id };
      state.suppressions = [...state.suppressions.filter(x => !(x.ruleId === s.ruleId && x.entity === s.entity)), s];
      save();
      return s;
    },
    removeSuppression(id) {
      const before = state.suppressions.length;
      state.suppressions = state.suppressions.filter(s => s.id !== id);
      if (state.suppressions.length === before) throw fail('no such suppression', 404);
      save();
      return { removed: id };
    },
    state: () => state
  };
}

// Everything the Detections page shows, from the latest collector run, the inventory rules and the triage state.
export function detectionsView({ collected, store, now = new Date() }) {
  const st = store.state();
  const runs = new Map((collected?.runs || []).map(r => [r.ruleId, r]));
  const active = st.suppressions.filter(s => !s.until || Date.parse(s.until) > now.getTime());
  const alerts = Object.values(st.alerts).map(a => {
    const rule = RULE_BY_ID[a.ruleId];
    const sup = active.find(s => suppressionMatches(s, a, now));
    return { ...a, severity: a.severity || rule.severity, rule: rule.title, mitre: rule.mitre, source: rule.source, suppressed: sup ? sup.id : null };
  }).sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity) || Date.parse(y.at) - Date.parse(x.at));
  const thirty = now.getTime() - 30 * DAY;
  const rules = RULES.map(r => {
    const run = r.source === 'inventory' ? { state: 'ok', ranAt: null, message: null } : (runs.get(r.id) || { state: 'off', message: 'Not run yet: the detections collector runs with the hourly collection (or press Run collectors now on Collectors).' });
    const mine = alerts.filter(a => a.ruleId === r.id);
    return { id: r.id, title: r.title, source: r.source, severity: r.severity, mitre: r.mitre.map(id => ({ id, ...TECHNIQUES[id] })), what: r.what, falsePositives: r.falsePositives,
      response: r.response, kql: r.kql || null, permission: PERMISSION[r.source] || null, run,
      alerts30: mine.filter(a => Date.parse(a.at) >= thirty).length, suppressions: active.filter(s => s.ruleId === r.id).length };
  });
  // ATT&CK coverage: each technique, the rules that cover it, and whether one of them is actually running.
  const coverage = Object.entries(TECHNIQUES).map(([id, t]) => {
    const by = rules.filter(r => r.mitre.some(m => m.id === id));
    return { id, ...t, rules: by.map(r => r.id), running: by.some(r => r.run.state === 'ok') };
  }).sort((a, b) => TACTIC_ORDER.indexOf(a.tactic) - TACTIC_ORDER.indexOf(b.tactic) || a.id.localeCompare(b.id));
  const open = alerts.filter(a => !a.suppressed && (a.status === 'New' || a.status === 'Investigating'));
  return {
    generatedAt: now.toISOString(), collectedAt: collected?.collectedAt || null, collectedOn: collected?.host || null, grantScript: GRANT_SCRIPT, setup: SETUP,
    summary: { open: open.length, new: open.filter(a => a.status === 'New').length, highOrCritical: open.filter(a => a.severity === 'critical' || a.severity === 'high').length,
      rules: rules.length, running: rules.filter(r => r.run.state === 'ok').length, needPermission: rules.filter(r => r.run.state === 'permission').length,
      failing: rules.filter(r => r.run.state === 'error').length, techniques: coverage.length, techniquesRunning: coverage.filter(c => c.running).length,
      suppressed: alerts.filter(a => a.suppressed).length },
    alerts, rules, coverage, suppressions: active
  };
}
