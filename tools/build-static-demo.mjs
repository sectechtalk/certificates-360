// Builds the public demo as static files (for GitHub Pages): the dashboard plus a frozen copy of every GET answer it
// reads, made from the fictional contoso.example demo inbox (tools/make-demo-inbox.mjs). No server runs on the
// internet, nothing is collected, and every button that would change something answers "read-only public demo".
// Usage: node tools/build-static-demo.mjs <output folder>      (.github/workflows/pages.yml runs it daily)
import { mkdtempSync, mkdirSync, writeFileSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export async function buildStaticDemo(outDir) {
  const out = path.resolve(outDir);
  const work = mkdtempSync(path.join(tmpdir(), 'c360-static-'));
  const inbox = path.join(work, 'inbox');
  execFileSync(process.execPath, [path.join(root, 'tools', 'make-demo-inbox.mjs'), inbox], { stdio: 'ignore' });
  // Demo settings only: fictional data, no sign-in, read only, no collectors, no site config, nothing from a .env.
  Object.assign(process.env, {
    C360_DEMO: '1', C360_AUTH: 'demo', C360_READONLY: '1', C360_HOST: 'HOST01', C360_COLLECT_MINUTES: '0',
    C360_INBOX: inbox, C360_TESTS: path.join(work, 'tests'), C360_CSR: path.join(work, 'csr'),
    C360_CONFIG: path.join(root, 'config', 'c360.container.sample.json'), C360_ALLOWED_HOSTS: '',
  });
  const { createApp } = await import('../server/index.mjs');
  const { createRenewalStore } = await import('../server/renewals.mjs');
  const { createAgentStore } = await import('../server/agents.mjs');
  const { createHostQueue } = await import('../server/hostqueue.mjs');
  const csr = path.join(work, 'csr'), tests = path.join(work, 'tests');
  // A fictional AD CS target, so the AD CS targets page shows how a CA is listed.
  mkdirSync(tests, { recursive: true });
  writeFileSync(path.join(tests, 'adcs-targets.json'), JSON.stringify({ targets: [{ id: 'ca01', name: 'Contoso Issuing CA 01', connect: 'hyperv', vm: 'CA01', secret: 'contoso-ca-admin', owner: 'Contoso PKI team', enabled: true, addedAt: new Date().toISOString(), addedBy: 'demo' }] }));
  writeFileSync(path.join(tests, 'adcs-targets.state.json'), JSON.stringify({ ca01: { lastRunAt: new Date().toISOString(), ok: true, forest: 'contoso.example', message: 'ok', ranOn: 'HOST01' } }));
  const app = createApp({ inboxDir: inbox, readOnly: true, proofsDir: tests, hostQueue: createHostQueue(tests),
    renewals: createRenewalStore(csr, { inboxDir: inbox }), agents: createAgentStore(csr),
    fetchImpl: async () => { throw new Error('no network in the static demo build'); } });
  const server = await new Promise(resolve => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const get = async p => {
    const res = await fetch(base + p);
    if (!res.ok) throw new Error(`GET ${p} -> HTTP ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  };
  const files = new Map();
  try {
    for (const p of ['/auth/me', '/api/health', '/api/inventory', '/api/renewals', '/api/agents', '/api/collect', '/api/tests/scripts', '/api/adcs/evidence.json', '/api/adcs/evidence.csv', '/api/adcs/tracker', '/api/adcs/targets', '/api/adcs/report.html', '/api/adcs/evidence-pack.zip', '/api/detections', '/api/risk/trend', '/api/risk/report.html', '/api/risk/evidence-pack.zip']) files.set(p, await get(p));
    const inv = JSON.parse(files.get('/api/inventory'));
    for (const c of inv.certificates.filter(x => x.hasDer)) {
      const p = `/api/certificates/${encodeURIComponent(c.id)}/pem`;
      files.set(p, await get(p));
    }
  } finally { server.close(); }
  // /api/health names the container's inbox folder; the static copy has none.
  const health = JSON.parse(files.get('/api/health'));
  delete health.inbox;
  files.set('/api/health', Buffer.from(JSON.stringify(health)));

  if (existsSync(out)) rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(path.join(root, 'public'), out, { recursive: true });
  for (const [p, body] of files) {
    const to = path.join(out, ...p.split('/').filter(Boolean).map(decodeURIComponent));
    mkdirSync(path.dirname(to), { recursive: true });
    writeFileSync(to, body);
  }
  rmSync(work, { recursive: true, force: true });
  return { out, files: [...files.keys()], certificates: JSON.parse(files.get('/api/inventory')).certificates.length };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outDir = process.argv[2];
  if (!outDir) { console.error('Usage: node tools/build-static-demo.mjs <output folder>'); process.exit(2); }
  const r = await buildStaticDemo(outDir);
  console.log(`Static demo in ${r.out}: ${readdirSync(r.out).length} top-level entries, ${r.files.length} API answers, ${r.certificates} fictional certificates.`);
}
