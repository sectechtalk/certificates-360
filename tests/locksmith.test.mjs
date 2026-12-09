// Locksmith cross-check: Locksmith's Mode 2 rows from the CA lined up against c360's own ESC findings, and the collector
// rules (Mode 2 only, pinned and hash-checked script, never installs RSAT).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cleanAdcs, auditAdcs, auditAdcsForests } from '../server/adcs.mjs';
import { cleanLocksmith, locksmithCrossCheck, lsTechnique } from '../server/locksmith.mjs';

const D = 'S-1-5-21-1111111111-2222222222-3333333333', sid = r => `${D}-${r}`;
const ace = (name, s, ...rights) => ({ name, sid: s, type: 'Allow', rights });
const DU = ace('CONTOSO\\Domain Users', sid(513), 'Enroll'), DA = ace('CONTOSO\\Domain Admins', sid(512), 'GenericAll');
const tpl = (name, o = {}) => ({ name, displayName: name, schemaVersion: 2, nameFlag: 0, enrollmentFlag: 0, raSignature: 0, ekus: ['1.3.6.1.5.5.7.3.2'], owner: { sid: sid(519) }, aces: [DA], ...o });
const ca = (o = {}) => ({ name: 'Contoso CA', dnsHostName: 'ca01.contoso.example', local: true, published: [], editFlags: 0x11014e, interfaceFlags: 0x641, disableExtensions: [],
  security: [ace('BUILTIN\\Administrators', 'S-1-5-32-544', 'ManageCA', 'ManageCertificates')], aces: [DA], web: { installed: false, apps: [] }, ntlm: { restrictReceiving: 2, lmCompatibilityLevel: 5 }, ...o });
const raw = locksmith => ({ forest: { name: 'contoso.example', domains: ['contoso.example'] },
  templates: [tpl('VPN', { nameFlag: 1, aces: [DA, DU] }), tpl('UserLegacy', { nameFlag: 1, schemaVersion: 1, ekus: ['1.3.6.1.5.5.7.3.1'], aces: [DA, DU] })],
  cas: [ca({ published: ['VPN', 'UserLegacy'], interfaceFlags: 0x41 })], locksmith });
const issue = (technique, name, extra = {}) => ({ forest: 'contoso.example', technique, name, issue: `${technique} on ${name}`, risk: 'High', ...extra });

test('technique names map onto c360 attack paths', () => {
  assert.equal(lsTechnique('ESC15/EKUwu'), 'ESC15');
  assert.equal(lsTechnique('DETECT'), 'Auditing');
  assert.equal(lsTechnique('esc1'), 'ESC1');
  assert.equal(lsTechnique(''), 'Other');
});

test('cleanLocksmith keeps only the expected fields and caps the rows', () => {
  const c = cleanLocksmith({ ran: true, version: '2026.12.51951', commit: 'dcd014d', computer: 'CA01', issues: [...Array(600)].map((_, i) => ({ ...issue('ESC1', `T${i}`), secret: 'x' })) });
  assert.equal(c.issues.length, 500);
  assert.deepEqual(Object.keys(c.issues[0]).sort(), ['forest', 'issue', 'name', 'risk', 'technique']);
  assert.equal(cleanLocksmith(null), null);
  assert.equal(cleanLocksmith({ ran: 'yes' }).ran, false);
});

test('cross-check: agree, Locksmith only, c360 only, not compared', () => {
  const a = auditAdcs(cleanAdcs(raw({ ran: true, version: '2026.12.51951', issues: [
    issue('ESC1', 'VPN'), issue('ESC11', 'Contoso CA'), issue('ESC17', 'WebServer'), issue('DETECT', 'Contoso CA')] })));
  const esc = a.findings.map(f => f.esc).sort();
  assert.ok(esc.includes('ESC1') && esc.includes('ESC11') && esc.includes('ESC15'), esc.join(','));
  const by = s => a.locksmith.rows.filter(r => r.status === s).map(r => `${r.esc}:${r.object}`).sort((x, y) => x.localeCompare(y, 'en', { numeric: true }));
  assert.deepEqual(by('agree'), ['ESC1:VPN', 'ESC11:Contoso CA']);
  assert.deepEqual(by('locksmith-only'), ['ESC17:WebServer']);
  assert.deepEqual(by('c360-only'), ['ESC15:UserLegacy']);
  assert.ok(by('not-compared').includes('Auditing:Contoso CA'));
  assert.equal(a.locksmith.summary.agree, 2);
  assert.equal(a.locksmith.rows[0].status, 'locksmith-only');   // what to look at first
});

test('not run: the reason is shown and nothing is compared', () => {
  const a = auditAdcs(cleanAdcs(raw({ ran: false, reason: 'Not run: Locksmith needs the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) on CA01. c360 does not install it.', issues: [] })));
  assert.equal(a.locksmith.ran, false);
  assert.match(a.locksmith.reason, /does not install it/);
  assert.equal(a.locksmith.rows.length, 0);
  assert.equal(locksmithCrossCheck(null, []), null);
});

test('forest view lists one Locksmith result per CA run, and none when the run had no block', () => {
  const data = cleanAdcs(raw({ ran: true, issues: [issue('ESC1', 'VPN')] }));
  const one = auditAdcsForests([{ data, collectedAt: '2026-12-07T10:00:00Z', host: 'host01' }]);
  assert.equal(one.locksmith.length, 1);
  assert.equal(one.locksmith[0].forest, 'contoso.example');
  const none = auditAdcsForests([{ data: cleanAdcs(raw(undefined)), collectedAt: '2026-12-07T10:00:00Z', host: 'host01' }]);
  assert.deepEqual(none.locksmith, []);
  const other = cleanAdcs({ ...raw({ ran: true, issues: [] }), forest: { name: 'fabrikam.example', domains: ['fabrikam.example'] } });
  const two = auditAdcsForests([{ data, collectedAt: '2026-12-07T10:00:00Z', host: 'host01' }, { data: other, collectedAt: '2026-12-07T10:00:00Z', host: 'host01' }]);
  assert.deepEqual(two.locksmith.map(l => l.forest).sort(), ['contoso.example', 'fabrikam.example']);
});

test('collector: Locksmith runs in Mode 2 only, from a pinned hash-checked copy, and never installs RSAT', () => {
  const ps = readFileSync(new URL('../tools/Invoke-C360AdcsAudit.ps1', import.meta.url), 'utf8');
  const calls = [...ps.matchAll(/-Mode\s+(\d)/g)].map(m => m[1]);
  assert.ok(calls.length >= 1);
  assert.deepEqual([...new Set(calls)], ['2']);
  assert.match(ps, /\$LocksmithCommit = '[0-9a-f]{40}'/);
  assert.match(ps, /\$LocksmithSha256 = '[0-9A-F]{64}'/);
  assert.match(ps, /Get-FileHash -LiteralPath \$LocksmithFile -Algorithm SHA256/);
  assert.match(ps, /Get-Module -ListAvailable -Name ActiveDirectory/);
  assert.doesNotMatch(ps, /Install-WindowsFeature|Add-WindowsCapability|Install-Module|Install-RSAT/);
  assert.match(ps, /Remove-Item -LiteralPath \$dir -Recurse -Force/);
});
