// Every c360 scheduled task that runs as the signed-in user must start PowerShell with no console window
// (conhost.exe --headless via tools/C360.TaskAction.ps1). A task action that starts pwsh directly flashes a window
// on the desktop on every run. Tasks that run as SYSTEM (the renewal agent) never show one and are exempt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const files = [
  ...readdirSync(path.join(root, 'tools')).filter((f) => f.endsWith('.ps1')).map((f) => path.join('tools', f)),
  ...readdirSync(path.join(root, 'scripts')).filter((f) => f.endsWith('.ps1')).map((f) => path.join('scripts', f)),
];
const systemOnly = new Set([path.join('tools', 'Request-C360Renewal.ps1')]);

test('scheduled tasks start PowerShell hidden (conhost --headless)', () => {
  const offenders = [];
  for (const f of files) {
    const src = readFileSync(path.join(root, f), 'utf8');
    if (!/Register-ScheduledTask\b/.test(src) || systemOnly.has(f)) continue;
    if (/New-ScheduledTaskAction\b/.test(src)) offenders.push(`${f}: uses New-ScheduledTaskAction (use New-C360TaskAction)`);
    if (!/New-C360TaskAction\b/.test(src)) offenders.push(`${f}: registers a task without New-C360TaskAction`);
  }
  assert.deepEqual(offenders, []);
});

test('the launcher wraps PowerShell in conhost --headless', () => {
  const src = readFileSync(path.join(root, 'tools', 'C360.TaskAction.ps1'), 'utf8');
  assert.match(src, /System32\\conhost\.exe/);
  assert.match(src, /--headless/);
});

test('c360 host tests runs every 2 minutes', () => {
  const src = readFileSync(path.join(root, 'scripts', 'Initialize-C360Host.ps1'), 'utf8');
  assert.match(src, /New-TimeSpan -Minutes 2\)/);
  assert.doesNotMatch(src, /RepetitionInterval \(New-TimeSpan -Minutes 1\)/);
});
