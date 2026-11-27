// Runs the collectors inside the container on a timer (C360_COLLECT_MINUTES, 0 = off) and keeps the last result
// for /api/collect. One run at a time; a run that hangs is killed after 20 minutes.
// The entra, keyvault and detections sources run in Node (entra: the shared @sectechtalk/f360-collector package), first and on
// their own, so a slow TLS sweep never delays them; every other source runs in PowerShell (collectors/Invoke-C360Collect.ps1).
import { spawn } from 'node:child_process';
import path from 'node:path';
import { collectEntra, writeEnvelope } from './entra.mjs';
import { collectKeyVaults, keyVaultNames } from './keyvault.mjs';
import { collectDetections } from './detections.mjs';

export function splitSources(sources) {
  const list = String(sources || '').split(',').map(s => s.trim()).filter(Boolean);
  const node = ['entra', 'keyvault', 'detections'];
  return { entra: list.includes('entra'), keyvault: list.includes('keyvault'), detections: list.includes('detections'), pwsh: list.filter(s => !node.includes(s)).join(',') };
}

export function createScheduler({ root, minutes = Number(process.env.C360_COLLECT_MINUTES || 0),
  sources = process.env.C360_COLLECT_SOURCES || 'pkilab,luna,ct,file,tlsscan,entra,keyvault,detections', run = defaultRun,
  runEntra = defaultRunEntra, runKeyVault = defaultRunKeyVault, runDetections = defaultRunDetections } = {}) {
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
      if (split.detections) {
        try { entraLine += `${await runDetections(root)}\n`; } catch (err) { entraLine += `detections failed: ${err.message}\n`; }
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
    const tick = () => { state.next = new Date(Date.now() + minutes * 60_000).toISOString(); collect().catch(() => {}); };
    setTimeout(tick, 5_000);                      // first run shortly after start
    timer = setInterval(tick, minutes * 60_000);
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

async function defaultRunDetections(root) {
  const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
  const e = await collectDetections();
  writeEnvelope(e, inbox);
  const by = st => e.detections.runs.filter(r => r.state === st).length;
  return `detections: ${by('ok')} rules ran, ${e.detections.hits.length} hits${by('permission') ? `, ${by('permission')} need a Graph permission` : ''}${by('error') ? `, ${by('error')} failed` : ''}${e.errors.length ? `, problems: ${e.errors.join(' | ')}` : ''}`;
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
