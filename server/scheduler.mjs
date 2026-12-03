// Runs the collectors inside the container on a timer (C360_COLLECT_MINUTES, 0 = off) and keeps the last result
// for /api/collect. One run at a time; a run that hangs is killed after 20 minutes.
// The entra, keyvault, awscloud, gcpcloud, detections, digicert and sectigo sources run in Node (entra: the shared @sectechtalk/f360-collector package), first and on
// their own, so a slow TLS sweep never delays them; every other source runs in PowerShell (collectors/Invoke-C360Collect.ps1).
import { spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import path from 'node:path';
import { collectEntra, writeEnvelope } from './entra.mjs';
import { collectKeyVaults, keyVaultNames } from './keyvault.mjs';
import { collectDetections } from './detections.mjs';
import { collectAws, awsSettings, AWS_COLLECTOR } from './aws.mjs';
import { collectGcp, gcpSettings, GCP_COLLECTOR } from './gcp.mjs';
import { collectDigicert, digicertSettings } from './digicert.mjs';
import { collectSectigo, sectigoSettings } from './sectigo.mjs';

export function splitSources(sources) {
  const list = String(sources || '').split(',').map(s => s.trim()).filter(Boolean);
  const node = ['entra', 'keyvault', 'awscloud', 'gcpcloud', 'detections', 'digicert', 'sectigo'];
  return { entra: list.includes('entra'), keyvault: list.includes('keyvault'), awscloud: list.includes('awscloud'), gcpcloud: list.includes('gcpcloud'),
    detections: list.includes('detections'), digicert: list.includes('digicert'), sectigo: list.includes('sectigo'), pwsh: list.filter(s => !node.includes(s)).join(',') };
}

export function createScheduler({ root, minutes = Number(process.env.C360_COLLECT_MINUTES || 0),
  sources = process.env.C360_COLLECT_SOURCES || 'pkilab,luna,ct,file,tlsscan,entra,keyvault,awscloud,gcpcloud,detections,digicert,sectigo', run = defaultRun,
  runEntra = defaultRunEntra, runKeyVault = defaultRunKeyVault, runAws = defaultRunAws, runGcp = defaultRunGcp, runDetections = defaultRunDetections,
  runVendorCa = defaultRunVendorCa } = {}) {
  const state = { enabled: minutes > 0, minutes, sources, running: false, last: null, next: null };
  let timer = null;

  async function collect(reason = 'schedule') {
    if (state.running) return { skipped: 'a collection is already running' };
    state.running = true;
    const started = new Date();
    try {
      const split = splitSources(sources);
      let entraLine = '';
      if (split.entra) {
        try { entraLine = `${await runEntra(root)}\n`; } catch (err) { entraLine = `entra failed: ${err.message}\n`; }
      }
      if (split.keyvault) {
        try { entraLine += `${await runKeyVault(root)}\n`; } catch (err) { entraLine += `keyvault failed: ${err.message}\n`; }
      }
      if (split.awscloud) {
        try { entraLine += `${await runAws(root, reason)}\n`; } catch (err) { entraLine += `awscloud failed: ${err.message}\n`; }
      }
      if (split.gcpcloud) {
        try { entraLine += `${await runGcp(root, reason)}\n`; } catch (err) { entraLine += `gcpcloud failed: ${err.message}\n`; }
      }
      if (split.detections) {
        try { entraLine += `${await runDetections(root)}\n`; } catch (err) { entraLine += `detections failed: ${err.message}\n`; }
      }
      for (const id of ['digicert', 'sectigo']) {
        if (!split[id]) continue;
        try { entraLine += `${await runVendorCa(root, id)}\n`; } catch (err) { entraLine += `${id} failed: ${err.message}\n`; }
      }
      const { code, output } = split.pwsh ? await run(root, split.pwsh) : { code: 0, output: '' };
      state.last = { reason, started: started.toISOString(), finished: new Date().toISOString(), exitCode: code,
        output: (entraLine + output).slice(-4000) };
    } catch (err) {
      state.last = { reason, started: started.toISOString(), finished: new Date().toISOString(), exitCode: -1, output: String(err.message) };
    } finally { state.running = false; }
    return state.last;
  }
  function start() {
    if (!state.enabled) return;
    const tick = (reason = 'schedule') => { state.next = new Date(Date.now() + minutes * 60_000).toISOString(); collect(reason).catch(() => {}); };
    setTimeout(() => tick('startup'), 5_000);     // first run shortly after start (reads the cloud inventories too)
    timer = setInterval(() => tick(), minutes * 60_000);
    timer.unref?.();
  }
  function stop() { if (timer) clearInterval(timer); }
  return { state, collect, start, stop };
}

async function defaultRunEntra(root) {
  const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
  const e = await collectEntra();
  writeEnvelope(e, inbox);
  return `entra: ${e.sample ? 'sample tenant (no F360_TENANT_ID)' : 'tenant scan'}, ${e.credentials.length} credentials${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
}

async function defaultRunKeyVault(root) {
  if (!keyVaultNames().length) return 'keyvault: off (no C360_KEYVAULTS)';
  const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
  const e = await collectKeyVaults();
  writeEnvelope(e, inbox);
  return `keyvault: ${e.secrets.length} names${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
}

// The cloud inventories (certificates, secret and key names) change slowly and one of them bills per call (AWS Secrets
// Manager, $0.05 per 10,000), so a scheduled run re-reads them only when the last envelope is older than
// C360_CLOUD_INVENTORY_MINUTES (default 360). "Run collectors now" (manual) and the first run after start always do.
export function cloudInventoryDue(file, reason, env = process.env, nowMs = Date.now()) {
  if (reason === 'manual' || reason === 'startup') return true;
  const minutes = Number(env.C360_CLOUD_INVENTORY_MINUTES || 360);
  try { return nowMs - statSync(file).mtimeMs >= minutes * 60_000 - 60_000; } catch { return true; }
}
const inboxOf = root => path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
const host = () => process.env.C360_HOST || 'c360-host';

async function defaultRunAws(root, reason) {
  const s = awsSettings();
  if (s.mode === 'off') return 'awscloud: off (no C360_AWS_REGIONS)';
  const inbox = inboxOf(root);
  if (!cloudInventoryDue(path.join(inbox, `${AWS_COLLECTOR}-${host()}.json`), reason)) return 'awscloud: read less than C360_CLOUD_INVENTORY_MINUTES ago, skipped this run';
  const e = await collectAws();
  writeEnvelope(e, inbox);
  return `awscloud: ${e.certificates.length} certificates, ${e.secrets.length} secret and key names in ${s.regions.join(', ')}${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
}

async function defaultRunGcp(root, reason) {
  const s = gcpSettings();
  if (s.mode === 'off') return 'gcpcloud: off (no service account key)';
  const inbox = inboxOf(root);
  if (!cloudInventoryDue(path.join(inbox, `${GCP_COLLECTOR}-${host()}.json`), reason)) return 'gcpcloud: read less than C360_CLOUD_INVENTORY_MINUTES ago, skipped this run';
  const e = await collectGcp();
  writeEnvelope(e, inbox);
  return `gcpcloud: ${e.certificates.length} certificates, ${e.secrets.length} secret names in ${s.projects.join(', ') || 'no project'}${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
}

async function defaultRunDetections(root) {
  const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
  const e = await collectDetections();
  writeEnvelope(e, inbox);
  const by = st => e.detections.runs.filter(r => r.state === st).length;
  return `detections: ${by('ok')} rules ran, ${e.detections.hits.length} hits${by('permission') ? `, ${by('permission')} need a Graph permission` : ''}${by('error') ? `, ${by('error')} failed` : ''}${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
}

// DigiCert and Sectigo: off (no envelope, no row) until their secret file has a value; see server/digicert.mjs, sectigo.mjs.
async function defaultRunVendorCa(root, id) {
  const [settings, collect] = id === 'digicert' ? [digicertSettings, collectDigicert] : [sectigoSettings, collectSectigo];
  if (settings().mode === 'off') return `${id}: off (no ${id === 'digicert' ? 'DigiCert API key' : 'Sectigo secret'} in the vault yet)`;
  const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
  const e = await collect();
  writeEnvelope(e, inbox);
  return `${id}: ${e.certificates.length} certificates${e.errors.length ? `, problems: ${e.errors.slice(0, 5).join(' | ')}` : ''}`;
}

function defaultRun(root, sources) {
  return new Promise((resolve, reject) => {
    const child = spawn('pwsh', ['-NoProfile', '-File', path.join(root, 'collectors', 'Invoke-C360Collect.ps1'), '-Source', sources],
      { env: { ...process.env, TERM: 'dumb' } });
    let output = '';
    child.stdout.on('data', d => { output += d; });
    child.stderr.on('data', d => { output += d; });
    const kill = setTimeout(() => child.kill('SIGKILL'), 20 * 60_000);
    child.on('error', err => { clearTimeout(kill); reject(err); });
    child.on('close', code => { clearTimeout(kill); resolve({ code, output }); });
  });
}
