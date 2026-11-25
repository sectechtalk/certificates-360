// Writes a fictional demo inbox (contoso.example) so the dashboard can be tried or screenshotted without real data.
// Usage: node tools/make-demo-inbox.mjs <folder>
import { writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
const out = process.argv[2] || 'demo-inbox', now = Date.now(), D = 86400000;
mkdirSync(out, { recursive: true });
const h = s => createHash('sha256').update(s).digest('hex');
const iso = d => new Date(now + d * D).toISOString();
const cert = (cn, issuer, days, extra = {}) => ({ parsed: { sha256: h(cn + issuer + days), spkiSha256: h('k' + cn), subject: `CN=${cn}`, issuer: `CN=${issuer}`,
  notBefore: iso(days - 365), notAfter: iso(days), dnsNames: [cn], keyAlgorithm: extra.alg || 'RSA 2048', serial: h(cn).slice(0, 16) }, location: extra.loc || '', status: extra.status || null, keyHint: extra.hint });
const env = (collector, host, certificates, keys = []) => writeFileSync(`${out}/${collector}-${host}.json`,
  JSON.stringify({ schema: 'c360.envelope/1', collector, host, collectedAt: new Date().toISOString(), certificates, keys, errors: [] }));
env('adcs', 'HOST01', [cert('web01.contoso.example', 'Contoso Issuing CA 01', 210), cert('sql01.contoso.example', 'Contoso Issuing CA 01', 18),
  cert('vpn.contoso.example', 'Contoso Issuing CA 01', 95), cert('legacy-app.contoso.example', 'Contoso Issuing CA 01', -12),
  cert('old-portal.contoso.example', 'Contoso Issuing CA 01', 140, { status: 'Revoked' }), cert('Contoso Issuing CA 01', 'Contoso Root CA', 2900)]);
env('ejbca', 'HOST01', [cert('api.contoso.example', 'Contoso EJBCA Sub CA', 300, { alg: 'EC P-256' }), cert('mq.contoso.example', 'Contoso EJBCA Sub CA', 25, { alg: 'EC P-256' })]);
env('openbao', 'HOST01', [cert('svc-orders.apps.contoso.example', 'Contoso OpenBao Intermediate', 3, { alg: 'EC P-256' }), cert('svc-billing.apps.contoso.example', 'Contoso OpenBao Intermediate', 6, { alg: 'EC P-256' })]);
env('ct', 'HOST01', [cert('www.contoso.example', 'YE1', 61, { alg: 'EC P-256' }), cert('shop.contoso.example', 'YR1', 9), cert('status.contoso.example', 'YE1', 77, { alg: 'EC P-256' })]);
env('luna', 'HOST01', [cert('www.contoso.example', 'YE1', 61, { alg: 'EC P-256', loc: 'luna:partition1 object 12' })],
  [{ label: 'www-tls', store: 'luna:partition1', protection: 'hsm', extractable: false, spki: null, attributes: { sensitive: true, local: true } },
   { label: 'code-sign', store: 'luna:partition1', protection: 'hsm', extractable: false, attributes: { sensitive: true } }]);
env('windows', 'WEB01', [cert('web01.contoso.example', 'Contoso Issuing CA 01', 210, { loc: 'Cert:\\LocalMachine\\My' }), cert('vpn.contoso.example', 'Contoso Issuing CA 01', 95, { loc: 'Cert:\\LocalMachine\\My' })]);
env('windows', 'WEB02', [cert('web01.contoso.example', 'Contoso Issuing CA 01', 210, { loc: 'Cert:\\LocalMachine\\My' })]);
env('file', 'HOST01', [cert('www.contoso.example', 'YE1', 61, { alg: 'EC P-256', loc: '/data/posh-acme/LE_PROD/www.contoso.example/cert.cer' })]);
// TLS sweep from HOST01 over a documentation network (192.0.2.0/24): two servers share web01's certificate, one
// serves a self-signed appliance certificate nobody else knows, and one serves the public status certificate.
const tls = (c, target) => ({ ...c, location: `tls://${target}`, target });
env('tlsscan', 'HOST01', [
  tls(cert('web01.contoso.example', 'Contoso Issuing CA 01', 210), '192.0.2.10:443'),
  tls(cert('web01.contoso.example', 'Contoso Issuing CA 01', 210), '192.0.2.11:443'),
  tls(cert('printer-7f3a.contoso.example', 'printer-7f3a.contoso.example', 2600), '192.0.2.40:443'),
  tls(cert('status.contoso.example', 'YE1', 77, { alg: 'EC P-256' }), '192.0.2.20:8443')]);
// ServiceNow "Certificate Revocation" requests read by the windows/servicenow task: one for a certificate the CA has
// already revoked, one still waiting (web01, installed on two servers), and one whose serial c360 does not know.
const serialOf = cn => h(cn).slice(0, 16), sys = n => h('ritm' + n).slice(0, 32);
const ritm = (n, cn, reason, daysAgo, serial = serialOf(cn)) => ({ sysId: sys(n), number: `RITM00100${n}`, state: 'Open', priority: '3 - Moderate',
  openedAt: iso(-daysAgo).slice(0, 19).replace('T', ' '), openedBy: 'Pat Example', shortDescription: `Revoke certificate for ${cn}`,
  ca: cn.endsWith('.example') ? 'Contoso Issuing CA 01' : cn, serialNumber: serial.match(/../g).join(':'), reasonCode: reason, justification: 'Demo request',
  link: `https://dev00000.service-now.com/sc_req_item.do?sys_id=${sys(n)}` });
writeFileSync(`${out}/servicenow-HOST01.json`, JSON.stringify({ schema: 'c360.envelope/1', collector: 'servicenow', host: 'HOST01', collectedAt: new Date().toISOString(),
  certificates: [], keys: [], errors: [], requests: [
    ritm(1, 'old-portal.contoso.example', 'Superseded', 9),
    ritm(2, 'web01.contoso.example', 'Key compromise', 1),
    ritm(3, 'gone.contoso.example', 'Cessation of operation', 3, 'deadbeef00112233')] }));
// AD CS hardening audit (tools/Invoke-C360AdcsAudit.ps1) of a fictional forest: one open ESC1 template, one template
// helpdesk can edit (ESC4), a CA that still takes HTTP web enrollment with NTLM (ESC8) and unencrypted RPC (ESC11).
const dom = 'S-1-5-21-1111111111-2222222222-3333333333', sid = rid => `${dom}-${rid}`;
const ace = (name, s, ...rights) => ({ name, sid: s, type: 'Allow', rights });
const admins = [ace('CONTOSO\\Domain Admins', sid(512), 'GenericAll'), ace('CONTOSO\\Enterprise Admins', sid(519), 'GenericAll')];
const tpl = (name, displayName, o) => ({ name, displayName, schemaVersion: 2, nameFlag: 0, enrollmentFlag: 0, privateKeyFlag: 0, raSignature: 0, ekus: [], appPolicies: [], issuancePolicies: [],
  owner: { name: 'CONTOSO\\Enterprise Admins', sid: sid(519) }, ...o, aces: [...admins, ...(o.aces || [])] });
const SERVER = '1.3.6.1.5.5.7.3.1', CLIENT = '1.3.6.1.5.5.7.3.2', SMARTCARD = '1.3.6.1.4.1.311.20.2.2';
writeFileSync(`${out}/adcsaudit-HOST01.json`, JSON.stringify({ schema: 'c360.envelope/1', collector: 'adcsaudit', host: 'HOST01', collectedAt: new Date().toISOString(),
  certificates: [], keys: [], errors: [], adcs: {
    forest: { name: 'contoso.example', domains: ['contoso.example', 'emea.contoso.example'] }, collectedFrom: 'CA01',
    templates: [
      tpl('WebServer', 'Web Server', { schemaVersion: 1, nameFlag: 1, ekus: [SERVER], aces: [ace('CONTOSO\\Web Admins', sid(1105), 'Enroll')] }),
      tpl('User', 'User', { schemaVersion: 1, nameFlag: -1509949440, privateKeyFlag: 16, ekus: ['1.3.6.1.5.5.7.3.4', CLIENT], aces: [ace('CONTOSO\\Domain Users', sid(513), 'Enroll')] }),
      tpl('Machine', 'Computer', { schemaVersion: 1, nameFlag: 402653184, ekus: [CLIENT, SERVER], aces: [ace('CONTOSO\\Domain Computers', sid(515), 'Enroll')] }),
      tpl('ContosoVPN', 'Contoso VPN User', { nameFlag: 1, ekus: [CLIENT], aces: [ace('CONTOSO\\Domain Users', sid(513), 'Enroll')] }),
      tpl('ContosoAnyPurpose', 'Contoso Any Purpose (old)', { aces: [ace('NT AUTHORITY\\Authenticated Users', 'S-1-5-11', 'Enroll')] }),
      tpl('ContosoWorkstation', 'Contoso Workstation', { nameFlag: 402653184, ekus: [CLIENT], aces: [ace('CONTOSO\\Domain Computers', sid(515), 'Enroll', 'AutoEnroll'), ace('CONTOSO\\Helpdesk', sid(1107), 'GenericWrite')] }),
      tpl('ContosoSmartcard', 'Contoso Smartcard Logon', { nameFlag: 1, enrollmentFlag: 2, ekus: [CLIENT, SMARTCARD], aces: [ace('CONTOSO\\Domain Users', sid(513), 'Enroll')] })],
    cas: [{ name: 'Contoso Issuing CA 01', dnsHostName: 'ca01.contoso.example', domain: 'contoso.example', local: true,
      published: ['WebServer', 'User', 'Machine', 'ContosoVPN', 'ContosoWorkstation', 'ContosoSmartcard'],
      editFlags: 1114446, interfaceFlags: 1089, disableExtensions: [],
      security: [ace('BUILTIN\\Administrators', 'S-1-5-32-544', 'ManageCA', 'ManageCertificates'), ace('CONTOSO\\Domain Admins', sid(512), 'ManageCA', 'ManageCertificates'),
        ace('CONTOSO\\PKI Operators', sid(1110), 'ManageCertificates'), ace('NT AUTHORITY\\Authenticated Users', 'S-1-5-11', 'Enroll')],
      aces: [...admins, ace('CONTOSO\\Cert Publishers', sid(517), 'GenericAll')],
      web: { installed: true, apps: [{ path: '/CertSrv', site: 'Default Web Site', kind: 'webenrollment', http: true, https: true, sslRequired: false, epa: 'None', providers: ['Negotiate', 'NTLM'] }] },
      ntlm: { restrictReceiving: null, lmCompatibilityLevel: 3 } }],
    containers: [{ name: 'NTAuthCertificates', owner: { name: 'CONTOSO\\Enterprise Admins', sid: sid(519) }, aces: admins },
      { name: 'Certificate Templates', owner: { name: 'CONTOSO\\Enterprise Admins', sid: sid(519) }, aces: admins }],
    oidGroupLinks: [] } }));
