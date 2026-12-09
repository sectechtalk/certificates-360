// c360 server: serves the dashboard and the inventory built from the collector inbox.
// Sign-in (Entra ID with MFA, server/auth.mjs) is on by default and fails closed. HTTPS when a certificate is given.
import express from 'express';
import https from 'node:https';
import tlsLib from 'node:tls';
import { existsSync, statSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createAuth, authConfig } from './auth.mjs';
import { createCspReports, REPORT_ONLY_POLICY } from './csp-report.mjs';
import { requestGuard, configuredHosts } from './request-guard.mjs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadInbox, inboxSignature } from './store.mjs';
import { buildInventory } from './model.mjs';
import { createScheduler } from './scheduler.mjs';
import { SCRIPTS, testCertificate, testIssuer } from './tests.mjs';
import { certInfo } from './pkix.mjs';
import { createHostQueue } from './hostqueue.mjs';
import { matchRevocations, proofFromTest, STAGES } from './revocations.mjs';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRenewalStore, submitCommands, caChain, defenderCommands } from './renewals.mjs';
import { createAgentStore } from './agents.mjs';
import { adcsEvidence, adcsEvidenceCsv } from './adcs.mjs';
import { createAdcsTargets } from './adcs-targets.mjs';
import { createAdcsTracker, evidenceFiles, auditReportHtml, zip } from './adcs-tracker.mjs';
import { createDetectionStore, cleanDetections, inventoryHits, detectionsView } from './detections.mjs';
import { createRiskStore, certificateRisks, adcsRisks, detectionRisks, riskView, riskEvidenceFiles } from './risk.mjs';
import { createPqcStore, runPqcScan, pqcView, scanTargets } from './pqc.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const inbox = path.resolve(process.env.C360_INBOX || path.join(root, 'data', 'inbox'));
const port = Number(process.env.PORT || 3360);
const host = process.env.C360_BIND || '127.0.0.1';
const testsDir = path.resolve(process.env.C360_TESTS || path.join(root, 'data', 'tests'));
const csrDir = path.resolve(process.env.C360_CSR || path.join(root, 'data', 'csr'));
function siteConfig() {
  const file = process.env.C360_CONFIG || path.join(root, 'collectors', 'c360.config.json');
  try { return JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch { return {}; }
}
const testConfig = () => siteConfig().tests || {};
const inventoryOptions = () => ({ expectedIssuers: Array.isArray(siteConfig().ct?.expectedIssuers) ? siteConfig().ct.expectedIssuers : [], site: siteConfig().renewal || {} });
// What discovery looks at, for the text on the Discovery page: CT domains and expected CAs, TLS sweep targets and ports.
export function discoverySettings(cfg = {}) {
  const list = v => (Array.isArray(v) ? v.map(String) : []);
  return {
    domains: list(cfg.ct?.domains), includeSubdomains: cfg.ct?.includeSubdomains !== false, expectedIssuers: list(cfg.ct?.expectedIssuers),
    targets: (Array.isArray(cfg.tlsscan?.targets) ? cfg.tlsscan.targets : []).map(t => ({ target: String(t.cidr || t.host || ''), ports: list(t.ports ?? [443]).map(Number) })).filter(t => t.target),
    timeoutMs: Number(cfg.tlsscan?.timeoutMs ?? 1500), throttle: Number(cfg.tlsscan?.throttle ?? 64)
  };
}

// Reads cert.pem + key.pem and reloads them into a running https server when either file changes (renewal).
// Polls file times instead of watching: file events do not cross a Docker Desktop bind mount reliably.
// Key exchange groups for c360's own https (NSA PQC advisory, action 2): ML-KEM hybrids first (SecP384r1MLKEM1024 =
// CNSA 2.0, X25519MLKEM768 = what browsers send), then the classical ones. Only when this Node's OpenSSL has ML-KEM.
export const PQ_GROUPS = 'SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-384:P-256';
export function tlsGroups(make = o => tlsLib.createSecureContext(o)) {
  try { make({ ecdhCurve: PQ_GROUPS }); return { ecdhCurve: PQ_GROUPS }; } catch { return {}; }
}
export function createTlsReloader({ cert, key, read = f => readFileSync(f), stat = f => statSync(f), log = l => console.log(l), extra = {} }) {
  let seen = '';
  const stamp = () => [cert, key].map(f => { const s = stat(f); return `${s.mtimeMs}:${s.size}`; }).join('|');
  return {
    load() { seen = stamp(); return { cert: read(cert), key: read(key), ...extra }; },
    reloadIfChanged(server) {
      let now;
      try { now = stamp(); } catch { return false; }
      if (now === seen) return false;
      try {
        const pair = { cert: read(cert), key: read(key), ...extra };
        server.setSecureContext(pair);
        seen = now;
        log('c360: https certificate reloaded (cert.pem/key.pem changed)');
        return true;
      } catch (err) { log(`c360: new https certificate not loaded, keeping the old one: ${err.message}`); return false; }
    },
  };
}

// The key the c360 tools on the Docker host send as X-C360-Host-Key (see server/auth.mjs). Made on first use in the
// CSR folder (data/csr on the host, which only the Docker host can read); never sent anywhere else or logged.
export const READ_ONLY_MESSAGE = 'This is the read-only public demo with fictional data, so this button does nothing here. Run c360 yourself to try it: see the README.';

// Default owner of each forest's findings: the owner named on its AD CS target.
export const adcsOwners = audit => Object.fromEntries((audit?.forests || []).filter(f => f.target?.owner).map(f => [f.name, f.target.owner]));

const hostKeys = new Map();
export function hostToolsKey(dir) {
  if (hostKeys.has(dir)) return hostKeys.get(dir);
  const file = path.join(dir, 'host-tools.key');
  let key = '';
  try { key = readFileSync(file, 'utf8').trim(); } catch { /* not made yet */ }
  if (key.length < 32) {
    key = randomBytes(32).toString('hex');
    try { mkdirSync(dir, { recursive: true }); writeFileSync(file, key, { mode: 0o600 }); } catch { key = ''; }
  }
  hostKeys.set(dir, key);
  return key;
}

export function createApp({ inboxDir = inbox, now = () => new Date(), scheduler = null, fetchImpl = (...a) => fetch(...a),
  hostQueue = createHostQueue(testsDir), tests = testConfig, options = inventoryOptions, proofsDir = testsDir,
  renewals = createRenewalStore(csrDir, { inboxDir, now }), agents = createAgentStore(csrDir, { now }), renewalConfig = () => siteConfig().renewal || {}, discoveryConfig = () => discoverySettings(siteConfig()),
  auth = createAuth({ config: authConfig(), fetchImpl, port, hostKey: () => hostToolsKey(csrDir) }),
  adcsDir = proofsDir, adcsTargets = createAdcsTargets(adcsDir, { now }), adcsTracker = createAdcsTracker(adcsDir, { now }),
  detectionStore = createDetectionStore(proofsDir, { now }), riskStore = createRiskStore(proofsDir, { now }),
  pqcStore = createPqcStore(proofsDir), pqcScan = runPqcScan, pqcConfig = () => siteConfig().pqc || {},
  readOnly = process.env.C360_READONLY === '1' } = {}) {
  const app = express();
  app.locals.auth = auth;
  // Read-only public demo (C360_READONLY=1, with the fictional demo data): only GET and HEAD are answered, so nobody
  // on the internet can start a collection, a renewal, a test or anything else that changes or fetches something.
  if (readOnly) {
    app.use((req, res, next) => (req.method === 'GET' || req.method === 'HEAD' ? next()
      : res.status(403).json({ error: READ_ONLY_MESSAGE })));
  }
  // Trusted Types in report-only mode (Modern Web Guidance): the browser reports HTML/script sinks fed plain strings, blocking nothing.
  const cspReports = createCspReports();
  app.locals.cspReports = cspReports;
  if (!readOnly) app.use(cspReports.router);
  app.use(express.json({ limit: '64kb' }));
  app.use('/auth/callback', express.urlencoded({ extended: false, limit: '64kb' }));   // Entra posts the ID token here (form_post)
  // Parsing thousands of certificates on every request is wasteful: rebuild only when an inbox file changes
  // (or at most hourly, so day counts stay current).
  let cache = { key: null, at: 0, value: null };
  async function inventory() {
    const key = await inboxSignature(inboxDir);
    if (cache.key === key && Date.now() - cache.at < 3600_000) return cache.value;
    const { envelopes, rejected } = await loadInbox(inboxDir);
    const inv = buildInventory(envelopes, now(), options());
    // Detections: the latest detections collector run plus the rules on c360's own inventory; new hits become alerts.
    const detections = cleanDetections(envelopes);
    const e1Running = detections?.runs.some(r => r.ruleId === 'E1' && r.state === 'ok') || false;
    cache = { key, at: Date.now(), value: { inv, rejected, detections } };
    // A new AD CS audit updates the findings tracker (new items, items fixed = gone from a newer audit, today's trend point).
    if (inv.adcs) adcsTracker.sync(inv.adcs, adcsOwners(inv.adcs));
    detectionStore.sync([...(detections?.hits || []), ...inventoryHits(inv, now(), { e1Running })]);
    syncRisk(cache.value);
    return cache.value;
  }
  // Risk trend (server/risk.mjs): today's point and the certificate items, from the inventory, the AD CS tracker and the
  // Detections triage state. Cheap when nothing changed; run on every inventory rebuild and every Risk trend request.
  function syncRisk({ inv, detections }) {
    const alerts = detectionsView({ collected: detections, store: detectionStore, now: now() }).alerts;
    const tracker = adcsTracker.view();
    const input = { certRisks: certificateRisks(inv), others: [...adcsRisks(tracker), ...detectionRisks(alerts)], inventorySeen: inv.certificates.length > 0 };
    riskStore.sync(input);
    return { input, tracker, alerts };
  }
  async function riskNow() {
    const built = await inventory();
    const { input, tracker } = syncRisk(built);
    return riskView(riskStore.state(), { adcs: input.others.filter(i => i.area === 'AD CS'), detections: input.others.filter(i => i.area === 'Detections'), adcsTrend: tracker.trend, now: now() });
  }
  app.locals.inventory = inventory;
  app.disable('x-powered-by');
  // Host / Origin / custom-header guard: runs before every route except the CSP report collector.
  app.use(requestGuard({ allowedHosts: () => configuredHosts({ serverUrl: renewalConfig().serverUrl, publicUrl: auth.config.publicUrl }) }));
  app.use((req, res, next) => {
    res.set({ 'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
      ...(readOnly ? {} : { 'Content-Security-Policy-Report-Only': REPORT_ONLY_POLICY }) });
    next();
  });
  // Sign-in: every page and API below needs a signed-in person with MFA (or demo/none mode). See server/auth.mjs.
  app.use(auth.router);
  app.get('/api/health', (req, res) => res.json(auth.showDetails(req) ? { ok: true, inbox: inboxDir, hostName: process.env.C360_HOST || null, ...(readOnly ? { readOnly: true } : {}) } : { ok: true }));
  // Collector schedule status. POST /api/collect runs one now (no sign-in yet; requestGuard blocks cross-site calls).
  app.get('/api/collect', (req, res) => res.json(scheduler ? scheduler.state : { enabled: false }));
  app.post('/api/collect', async (req, res, next) => {
    if (!scheduler) return res.status(404).json({ error: 'collector schedule not enabled' });
    try { res.json(await scheduler.collect('manual')); } catch (err) { next(err); }
  });
  // Revocation proofs (CRL/OCSP results) survive restarts in <tests>/revocation-proofs.json. Read-only evidence only.
  const proofFile = path.join(proofsDir, 'revocation-proofs.json');
  let proofs = {};
  try { proofs = JSON.parse(readFileSync(proofFile, 'utf8')); } catch { proofs = {}; }
  const revocations = inv => matchRevocations(inv.requests || [], inv, proofs);
  app.get('/api/inventory', async (req, res, next) => {
    try {
      const { inv: built, rejected } = await inventory();
      const rev = revocations(built);
      const inv = { ...built, revocations: rev, summary: { ...built.summary, revocations: Object.fromEntries(STAGES.map(s => [s, rev.filter(r => r.stage === s).length])) } };
      // DER stays server-side unless asked for one certificate; it keeps the list payload small.
      const certificates = inv.certificates.map(({ der, ...c }) => ({ ...c, hasDer: Boolean(der) }));
      const discovery = { ...discoveryConfig(), collectMinutes: scheduler?.state?.enabled ? scheduler.state.minutes : null };
      res.json({ ...inv, certificates, rejected, discovery });
    } catch (err) { next(err); }
  });
  // SOC 2 evidence of the AD CS hardening audit (read-only): JSON with a SHA-256 over the evidence, or CSV rows.
  app.get('/api/adcs/evidence.json', async (req, res, next) => {
    try {
      const { inv } = await inventory();
      if (!inv.adcs) return res.status(404).json({ error: 'no AD CS audit yet: run tools/Invoke-C360AdcsAudit.ps1 on the Docker host' });
      res.attachment(`adcs-evidence-${now().toISOString().slice(0, 10)}.json`).json(adcsEvidence(inv.adcs, now()));
    } catch (err) { next(err); }
  });
  app.get('/api/adcs/evidence.csv', async (req, res, next) => {
    try {
      const { inv } = await inventory();
      if (!inv.adcs) return res.status(404).json({ error: 'no AD CS audit yet: run tools/Invoke-C360AdcsAudit.ps1 on the Docker host' });
      res.type('text/csv').attachment(`adcs-evidence-${now().toISOString().slice(0, 10)}.csv`).send(adcsEvidenceCsv(inv.adcs, now()));
    } catch (err) { next(err); }
  });
  // ---- AD CS targets (which CAs the audit reads), findings tracker and SOC 2 audit report ----
  const who = req => req.c360User?.name || req.c360User?.upn || 'c360 user';
  const dashboardOnly = (req, res) => { if (req.get('x-c360-request') === '1') return false; res.status(403).json({ error: 'missing X-C360-Request' }); return true; };
  app.get('/api/adcs/targets', (req, res) => res.json({ ...adcsTargets.list(), vault: process.env.C360_SECRET_VAULT || 'c360' }));
  app.post('/api/adcs/targets', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.status(201).json(adcsTargets.add(req.body || {}, who(req))); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/adcs/targets/:id/run', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(adcsTargets.requestRun(req.params.id)); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/adcs/targets/:id/remove', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(adcsTargets.remove(req.params.id)); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/adcs/targets/:id', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(adcsTargets.update(req.params.id, req.body || {})); } catch (err) { fail(res, err, next); }
  });
  const trackerNow = async () => { const { inv } = await inventory(); return { inv, tracker: adcsTracker.view() }; };
  app.get('/api/adcs/tracker', async (req, res, next) => {
    try { const { tracker } = await trackerNow(); res.json(tracker); } catch (err) { next(err); }
  });
  app.post('/api/adcs/tracker/:id', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(adcsTracker.update(req.params.id, req.body || {}, who(req))); } catch (err) { fail(res, err, next); }
  });
  app.get('/api/adcs/report.html', async (req, res, next) => {
    try {
      const { inv, tracker } = await trackerNow();
      if (!inv.adcs) return res.status(404).json({ error: 'no AD CS audit yet: add a target on the AD CS targets page' });
      const { evidenceSha256, files } = evidenceFiles(inv.adcs, tracker, { now: now() });
      // The report carries its own inline styles and no script; it is opened as a page or saved/printed as the audit record.
      res.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'");
      res.type('html').send(auditReportHtml(inv.adcs, tracker, { now: now(), evidenceSha256, files: files.filter(f => f.name !== 'report.html' && f.name !== 'SHA256SUMS.txt').map(f => ({ name: f.name, sha256: f.sha256 })) }));
    } catch (err) { next(err); }
  });
  app.get('/api/adcs/evidence-pack.zip', async (req, res, next) => {
    try {
      const { inv, tracker } = await trackerNow();
      if (!inv.adcs) return res.status(404).json({ error: 'no AD CS audit yet: add a target on the AD CS targets page' });
      const { files } = evidenceFiles(inv.adcs, tracker, { now: now() });
      res.type('application/zip').attachment(`adcs-audit-pack-${now().toISOString().slice(0, 10)}.zip`).send(zip(files, now()));
    } catch (err) { next(err); }
  });

  // ---- Risk trend across c360 (server/risk.mjs): register, daily trend, time to closure, SOC 2 report and evidence pack ----
  app.get('/api/risk/trend', async (req, res, next) => {
    try { res.json(await riskNow()); } catch (err) { next(err); }
  });
  app.get('/api/risk/report.html', async (req, res, next) => {
    try {
      const files = riskEvidenceFiles(await riskNow());
      res.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'");
      res.type('html').send(files.find(f => f.name === 'report.html').body);
    } catch (err) { next(err); }
  });
  app.get('/api/risk/evidence-pack.zip', async (req, res, next) => {
    try { res.type('application/zip').attachment(`risk-trend-pack-${now().toISOString().slice(0, 10)}.zip`).send(zip(riskEvidenceFiles(await riskNow()), now())); } catch (err) { next(err); }
  });

  // ---- Detections (server/detections.mjs): alerts from hunting rules, triage and suppressions. Read-only towards
  // Defender and Entra; the only thing a person changes here is c360's own triage state.
  app.get('/api/detections', async (req, res, next) => {
    try { const { detections } = await inventory(); res.json(detectionsView({ collected: detections, store: detectionStore, now: now() })); } catch (err) { next(err); }
  });
  app.post('/api/detections/alerts/:id', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(detectionStore.update(req.params.id, req.body || {}, who(req))); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/detections/suppressions', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.status(201).json(detectionStore.suppress(req.body || {}, who(req))); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/detections/suppressions/:id/remove', (req, res, next) => {
    if (dashboardOnly(req, res)) return;
    try { res.json(detectionStore.removeSuppression(req.params.id)); } catch (err) { fail(res, err, next); }
  });

  // ---- Closed-loop renewal (CSR relay; see server/renewals.mjs). c360 never makes keys and never contacts a CA. ----
  // renewal.hostRepo: the c360 folder on the Docker host, as the person types it there (default: the current folder).
  const withCommands = r => ({ ...r, submit: submitCommands(r, renewalConfig(), renewalConfig().hostRepo), defender: defenderCommands(r, renewalConfig().hostRepo) });
  const fail = (res, err, next) => (err.status ? res.status(err.status).json({ error: err.message }) : next(err));
  // The renewal token (manual command) or, from a renewal agent, { agent } once its key checks out and it is Trusted.
  const agentOf = req => (req.get('x-c360-agent') ? agents.authenticate(String(req.get('x-c360-agent')), String(req.get('x-c360-agent-key') || '')) : null);
  const tokenOf = req => {
    if (!req.get('x-c360-agent')) return String(req.get('x-c360-token') || '');
    const a = agentOf(req);
    return a && a.status === 'Trusted' ? { agent: a.computer } : '';
  };
  // ---- Renewal agents (scheduled task on each target computer; see server/agents.mjs) ----
  app.get('/api/agents', (req, res) => res.json({ agents: agents.list() }));
  app.post('/api/agents/register', (req, res, next) => {
    try { res.status(201).json(agents.register({ computer: req.body?.computer, key: req.get('x-c360-agent-key') || req.body?.key, version: req.body?.version })); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/agents/:computer/trust', (req, res, next) => {
    if (req.get('x-c360-request') !== '1') return res.status(403).json({ error: 'only the dashboard can trust an agent' });
    try { res.json(agents.trust(req.params.computer)); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/agents/:computer/remove', (req, res, next) => {
    if (req.get('x-c360-request') !== '1') return res.status(403).json({ error: 'only the dashboard can remove an agent' });
    try { res.json(agents.remove(req.params.computer)); } catch (err) { fail(res, err, next); }
  });
  app.get('/api/agent/status', (req, res) => {
    const a = agentOf(req);
    return a ? res.json({ computer: a.computer, status: a.status }) : res.status(403).json({ error: 'unknown agent or wrong key; run Request-C360Renewal.ps1 -Install again' });
  });
  app.get('/api/agent/renewals', (req, res) => {
    const a = agentOf(req);
    if (!a) return res.status(403).json({ error: 'unknown agent or wrong key; run Request-C360Renewal.ps1 -Install again' });
    if (a.status !== 'Trusted') return res.status(403).json({ error: `agent ${a.computer} is ${a.status}: press Trust for it on the c360 Renewals page` });
    res.json({ computer: a.computer, renewals: renewals.forAgent(a.computer) });
  });
  app.post('/api/renewals/:id/dispatch', (req, res, next) => {
    if (req.get('x-c360-request') !== '1') return res.status(403).json({ error: 'missing X-C360-Request' });
    try { res.json(renewals.noteDispatch(req.params.id, req.body || {})); } catch (err) { fail(res, err, next); }
  });
  app.get('/api/renewals', (req, res) => res.json({ serverUrl: renewalConfig().serverUrl || null, agentScript: renewalConfig().agentScript || null, renewals: renewals.list().map(withCommands) }));
  app.post('/api/renewals', async (req, res, next) => {
    try {
      const c = (await inventory()).inv.certificates.find(x => x.id === req.body?.certificateId);
      if (!c) return res.status(404).json({ error: 'certificate not found' });
      if (c.isCA) return res.status(400).json({ error: 'CA certificates are not renewed this way' });
      const { renewal, token } = renewals.create(c, { target: req.body.target, keyStore: req.body.keyStore || 'machine' });
      res.status(201).json({ renewal: withCommands(renewal), token });
    } catch (err) { fail(res, err, next); }
  });
  // Called by tools/Request-C360Renewal.ps1 on the target computer, with the token in X-C360-Token.
  app.get('/api/renewals/:id/request', (req, res) => {
    const r = renewals.request(req.params.id, tokenOf(req));
    return r ? res.json(r) : res.status(403).json({ error: 'unknown renewal or wrong token' });
  });
  app.post('/api/renewals/:id/csr', (req, res, next) => {
    try { res.json(withCommands(renewals.acceptCsr(req.params.id, tokenOf(req), req.body?.csr))); } catch (err) { fail(res, err, next); }
  });
  app.get('/api/renewals/:id/certificate', (req, res) => {
    const p = renewals.certificatePem(req.params.id, tokenOf(req));
    if (p === null) return res.status(403).json({ error: 'unknown renewal or wrong token' });
    if (!p) return res.status(202).json({ status: 'waiting for issuance' });
    res.type('application/x-pem-file').send(p);
  });
  // The issuing CA chain of the issued certificate (public CA certificates c360 already holds), for the target computer.
  app.get('/api/renewals/:id/chain', async (req, res, next) => {
    try {
      const x = renewals.issuedCert(req.params.id, tokenOf(req));
      if (x === null) return res.status(403).json({ error: 'unknown renewal or wrong token' });
      if (!x) return res.status(409).json({ error: 'not issued yet' });
      const cas = [...renewals.chainDers(req.params.id), ...(await inventory()).inv.certificates.filter(c => c.isCA && c.der).map(c => c.der)];
      res.json({ chain: caChain(x, cas) });
    } catch (err) { next(err); }
  });
  app.post('/api/renewals/:id/cancel', (req, res, next) => {
    try { res.json(renewals.cancel(req.params.id)); } catch (err) { fail(res, err, next); }
  });
  app.post('/api/renewals/:id/installed', (req, res, next) => {
    try { res.json(renewals.markInstalled(req.params.id, tokenOf(req), req.body || {})); } catch (err) { fail(res, err, next); }
  });

  app.get('/api/certificates/:id/pem', async (req, res, next) => {
    try {
      const c = (await inventory()).inv.certificates.find(x => x.id === req.params.id);
      if (!c || !c.der) return res.status(404).json({ error: 'not found or no DER for this certificate' });
      const body = c.der.match(/.{1,64}/g).join('\n');
      res.type('application/x-pem-file').attachment(`${(c.commonName || 'certificate').replace(/[^\w.-]/g, '_')}.pem`)
        .send(`-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`);
    } catch (err) { next(err); }
  });
  // Proof for one ServiceNow revocation request: runs the read-only CRL + OCSP certificate test on its certificate.
  app.post('/api/revocations/:sysId/prove', async (req, res, next) => {
    try {
      if (!/^[0-9a-f]{32}$/.test(req.params.sysId)) return res.status(400).json({ error: 'bad request id' });
      const { inv } = await inventory();
      const r = revocations(inv).find(x => x.sysId === req.params.sysId);
      if (!r) return res.status(404).json({ error: 'request not found' });
      const c = r.certificateId ? inv.certificates.find(x => x.id === r.certificateId) : null;
      if (!c) return res.status(422).json({ error: 'no certificate in the inventory has this serial number' });
      if (!c.der) return res.status(422).json({ error: 'c360 has only parsed fields for this certificate (no DER), so there are no CRL/OCSP URLs to check. The CA record is the proof.' });
      const pool = inv.certificates.filter(x => x.der && x.isCA).map(x => { try { return certInfo(x.der); } catch { return null; } }).filter(Boolean);
      const proof = proofFromTest(await testCertificate(c.der, 'full', { pool, fetchImpl, now: now(), name: (c.commonName || 'certificate').replace(/[^\w.-]/g, '_') }));
      proofs[r.sysId] = proof;
      try { mkdirSync(proofsDir, { recursive: true }); writeFileSync(proofFile, JSON.stringify(proofs)); } catch { /* kept in memory */ }
      res.json({ sysId: r.sysId, proof, stage: revocations(inv).find(x => x.sysId === r.sysId).stage });
    } catch (err) { next(err); }
  });
  // ---- Tests (read-only synthetic transactions) ----
  app.get('/api/tests/scripts', async (req, res) => res.json({ scripts: Object.entries(SCRIPTS).map(([id, s]) => ({ id, name: s.name, host: Boolean(s.host) })),
    hostName: process.env.C360_HOST || null, hostRunner: { lastSeen: await hostQueue.heartbeat(), pending: await hostQueue.pending() } }));
  app.post('/api/tests/certificate/:id', async (req, res, next) => {
    try {
      const { inv } = await inventory();
      const c = inv.certificates.find(x => x.id === req.params.id);
      if (!c) return res.status(404).json({ error: 'certificate not found' });
      if (!c.der) return res.status(422).json({ error: 'c360 only has parsed fields for this certificate (no DER), so its CRL/AIA/OCSP URLs are unknown. Certificates from the luna, ct, file and windows collectors carry DER.' });
      const scriptId = SCRIPTS[req.body?.script] ? req.body.script : 'full';
      const pool = inv.certificates.filter(x => x.der && x.isCA).map(x => { try { return certInfo(x.der); } catch { return null; } }).filter(Boolean);
      const result = await testCertificate(c.der, scriptId, { pool, fetchImpl, now: now(), name: (c.commonName || 'certificate').replace(/[^\w.-]/g, '_') });
      if (SCRIPTS[scriptId].host) {
        result.host = await hostQueue.submit({ type: 'certificate', certificateId: c.id, name: c.commonName || c.subject, chain: result.chainPem });
      }
      res.json(result);
    } catch (err) { next(err); }
  });
  app.post('/api/tests/issuer/:kind', async (req, res, next) => {
    try {
      if (!['adcs', 'openbao', 'letsencrypt'].includes(req.params.kind)) return res.status(404).json({ error: 'unknown issuer' });
      const { inv } = await inventory();
      res.json(await testIssuer(req.params.kind, inv, tests(), { fetchImpl, now: now() }));
    } catch (err) { next(err); }
  });
  // PQC readiness (server/pqc.mjs): providers and TLS services scored against the NSA PQC advisory and CNSA 2.0.
  // GET shows the last live check; POST runs a new one (TLS ClientHellos only, read-only) and keeps it in pqc-scan.json.
  let pqcRunning = null;
  const pqcOptions = () => ({ extra: pqcConfig().endpoints || [] });
  async function pqcCheck() {
    if (!pqcRunning) {
      pqcRunning = (async () => {
        const { inv } = await inventory();
        return pqcStore.write(await pqcScan(scanTargets(inv, pqcOptions()), { now }));
      })().finally(() => { pqcRunning = null; });
    }
    return pqcRunning;
  }
  app.locals.pqcCheck = pqcCheck;
  app.locals.pqcStore = pqcStore;
  app.get('/api/pqc', async (req, res, next) => {
    try { const { inv } = await inventory(); res.json({ ...pqcView(inv, pqcStore.read(), pqcOptions()), running: Boolean(pqcRunning) }); } catch (err) { next(err); }
  });
  app.post('/api/pqc/scan', async (req, res, next) => {
    try { await pqcCheck(); const { inv } = await inventory(); res.json(pqcView(inv, pqcStore.read(), pqcOptions())); } catch (err) { next(err); }
  });
  app.get('/api/tests/host/:id', async (req, res) => {
    const r = await hostQueue.result(req.params.id);
    if (!r) return res.status(404).json({ error: 'no such request' });
    res.json(r);
  });
  app.use(express.static(path.join(root, 'public'), { index: 'index.html' }));
  app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'internal error' }); });
  return app;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const scheduler = createScheduler({ root });
  scheduler.start();
  hostToolsKey(csrDir);   // make data/csr/host-tools.key now, so the host tools find it before the first request
  const app = createApp({ scheduler });
  // Rebuild hourly even when nobody has the page open, so the AD CS tracker and the risk trend get a point every day.
  const tick = () => app.locals.inventory().catch(err => console.log(`c360: inventory rebuild failed: ${err.message}`));
  setTimeout(tick, 30_000).unref();
  setInterval(tick, 3600_000).unref();
  // PQC readiness: a live TLS check of providers and TLS services once a day (and 5 minutes after start if the last one is older).
  const pqcTick = () => {
    const last = Date.parse(app.locals.pqcStore.read()?.at || 0) || 0;
    if (Date.now() - last > 23 * 3600_000) app.locals.pqcCheck().catch(err => console.log(`c360: PQC check failed: ${err.message}`));
  };
  setTimeout(pqcTick, 300_000).unref();
  setInterval(pqcTick, 3600_000).unref();
  const shown = host === '127.0.0.1' ? 'localhost' : host;
  app.listen(port, host, () => console.log(`c360 on http://${shown}:${port}  (inbox: ${inbox})`));
  // HTTPS as well when a certificate and key are mounted (PEM files in C360_TLS_DIR: cert.pem with the chain, key.pem).
  // Microsoft sign-in returns only to https:// addresses (or http://localhost). Plain http stays for agents and tools.
  const tlsDir = process.env.C360_TLS_DIR || path.join(root, 'local', 'tls');
  const cert = path.join(tlsDir, 'cert.pem'), key = path.join(tlsDir, 'key.pem');
  const httpsPort = Number(process.env.C360_HTTPS_PORT || 3443);
  let httpsServer = null;
  const tls = createTlsReloader({ cert, key, extra: tlsGroups() });
  const startHttps = () => {
    if (httpsServer || !(existsSync(cert) && existsSync(key))) return;
    try {
      const srv = https.createServer({ ...tls.load(), minVersion: 'TLSv1.2' }, app);
      // A listen failure (port taken, ...) is reported and retried a minute later instead of stopping c360.
      srv.on('error', err => { console.log(`c360: https on port ${httpsPort} failed: ${err.message}`); if (httpsServer === srv) httpsServer = null; });
      httpsServer = srv.listen(httpsPort, host, () => console.log(`c360 on https://${shown}:${httpsPort}  (certificate from ${tlsDir})`));
    } catch (err) { httpsServer = null; console.log(`c360: https not started (cert.pem/key.pem in ${tlsDir}): ${err.message}`); }
  };
  startHttps();
  // A certificate added later starts https within a minute; a renewed one (Let's Encrypt, about every 60 days) is
  // loaded into the running server. No restart needed for either.
  setInterval(() => (httpsServer ? tls.reloadIfChanged(httpsServer) : startHttps()), 60_000).unref();
}
