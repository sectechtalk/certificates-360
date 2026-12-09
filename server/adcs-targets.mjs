// AD CS targets: which CAs the AD CS audit reads. One list, data/tests/adcs-targets.json, shared with the Docker host
// (the folder is mounted in the container at /data/tests). The c360 page adds, pauses and removes targets and asks for
// a run; the scheduled task on the host (tools/Invoke-C360AdcsAudit.ps1 -Scheduled, every 15 minutes) reads the list,
// audits what is due or asked for, and writes adcs-targets.state.json. The page never sees or stores a password: a
// target names a vault secret on the host, and the host refuses any secret that is not a login (PSCredential).
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const ID = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const VM = /^[A-Za-z0-9][A-Za-z0-9 _.()-]{0,63}$/;
const SECRET = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const USER = /^([A-Za-z0-9][A-Za-z0-9_.-]{0,63}\\[A-Za-z0-9][A-Za-z0-9_.$ -]{0,63}|[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190})$/;
const TEXT = /^[^\u0000-\u001f\u007f<>]{1,100}$/;
// A CA server's full DNS name (network targets): at least two labels, letters, digits and hyphens.
const HOST = /^(?=.{3,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
export const slug = s => String(s || '').toLowerCase().replace(/[^a-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);

function err(message, status = 400) { const e = new Error(message); e.status = status; return e; }
const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8').replace(/^﻿/, '')); } catch { return null; } };
function writeJson(file, value) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(`${file}.tmp`, JSON.stringify(value, null, 2));
  renameSync(`${file}.tmp`, file);
}

// Checks one target as typed on the page (or in the file); returns the clean target or throws a 400 with the reason.
export function cleanTarget(t, { now = new Date(), by = null } = {}) {
  if (!t || typeof t !== 'object') throw err('target must be an object');
  // network: a CA read over the network from the Docker host (the default when a server is given); hyperv: a CA VM on the
  // Docker host (PowerShell Direct); local: the Docker host is the CA.
  const server = String(t.server || '').trim().toLowerCase(), domain = String(t.domain || '').trim().toLowerCase();
  const connect = ['local', 'hyperv', 'network'].includes(t.connect) ? t.connect : (server || !t.vm ? 'network' : 'hyperv');
  const vm = String(t.vm || '').trim(), secret = String(t.secret || '').trim(), user = String(t.user || '').trim();
  const name = String(t.name || (connect === 'network' ? server : vm) || '').trim(), owner = String(t.owner || 'PKI team').trim();
  if (connect === 'hyperv' && !VM.test(vm)) throw err('VM name: letters, digits, space, _ . ( ) -, up to 64 characters (the Hyper-V VM that runs the CA)');
  if (connect === 'network') {
    if (!HOST.test(server)) throw err('CA server: its full DNS name, for example ca01.contoso.example');
    if (domain && !HOST.test(domain)) throw err('domain: a DNS domain name, for example contoso.example (leave empty to use the rest of the server name)');
  }
  if (connect !== 'local' && !SECRET.test(secret)) throw err('vault secret: letters, digits, _ . -, up to 64 characters (the secret that holds the login on the Docker host)');
  if (user && !USER.test(user)) throw err('user: DOMAIN\\name or name@domain (leave empty when the secret is a full login)');
  if (!TEXT.test(name)) throw err('name: up to 100 characters, no < >');
  if (!TEXT.test(owner)) throw err('owner: up to 100 characters, no < >');
  const id = slug(t.id || (connect === 'local' ? `local-${name}` : connect === 'network' ? server : vm));
  if (!ID.test(id)) throw err('could not make an id from that name');
  return { id, name, connect, vm: connect === 'hyperv' ? vm : '', server: connect === 'network' ? server : '', domain: connect === 'network' ? domain : '',
    secret: connect === 'local' ? '' : secret, user, owner, enabled: t.enabled !== false,
    addedAt: typeof t.addedAt === 'string' && !Number.isNaN(Date.parse(t.addedAt)) ? t.addedAt : now.toISOString(), addedBy: String(t.addedBy || by || 'c360 page').slice(0, 100) };
}

export function createAdcsTargets(dir, { now = () => new Date() } = {}) {
  const file = path.join(dir, 'adcs-targets.json');
  const stateFile = path.join(dir, 'adcs-targets.state.json');
  const requestsFile = path.join(dir, 'adcs-run-requests.json');
  const load = () => { const j = readJson(file); return Array.isArray(j?.targets) ? j.targets : null; };
  const save = targets => writeJson(file, { targets });
  const requests = () => readJson(requestsFile) || {};
  return {
    file,
    // Every target with its last run (written by the host) and whether a run is waiting.
    list() {
      const raw = load();
      const state = readJson(stateFile) || {}, req = requests();
      const targets = (raw || []).map(t => { try { return cleanTarget(t); } catch { return null; } }).filter(Boolean).map(t => {
        const s = state[t.id] && typeof state[t.id] === 'object' ? state[t.id] : null;
        const last = s ? { at: typeof s.lastRunAt === 'string' ? s.lastRunAt : null, ok: s.ok === true, forest: s.forest ? String(s.forest).slice(0, 200) : null, message: s.message ? String(s.message).slice(0, 500) : null, ranOn: s.ranOn ? String(s.ranOn).slice(0, 64) : null } : null;
        const asked = req[t.id] || req.all || null;
        return { ...t, last, runRequestedAt: asked, runPending: Boolean(asked && (!last?.at || Date.parse(asked) > Date.parse(last.at))) };
      });
      return { targets, listExists: raw !== null };
    },
    add(input, by) {
      const t = cleanTarget({ ...input, addedAt: undefined, addedBy: by }, { now: now(), by });
      const list = load() || [];
      if (list.some(x => slug(x.id) === t.id)) throw err(`a target with id ${t.id} already exists`, 409);
      save([...list, t]);
      this.requestRun(t.id);
      return t;
    },
    update(id, patch) {
      const list = load() || [];
      const i = list.findIndex(x => slug(x.id) === id);
      if (i < 0) throw err('no such target', 404);
      const cur = cleanTarget(list[i]);
      const next = cleanTarget({ ...cur, ...['name', 'owner', 'enabled', 'secret', 'user', 'vm', 'server', 'domain'].reduce((o, k) => (patch?.[k] === undefined ? o : { ...o, [k]: patch[k] }), {}), id: cur.id });
      list[i] = next;
      save(list);
      return next;
    },
    remove(id) {
      const list = load() || [];
      if (!list.some(x => slug(x.id) === id)) throw err('no such target', 404);
      save(list.filter(x => slug(x.id) !== id));
      return { removed: id };
    },
    // "Run now": the host task picks it up within 15 minutes. 'all' asks for every enabled target.
    requestRun(id) {
      if (id !== 'all' && !(load() || []).some(x => slug(x.id) === id)) throw err('no such target', 404);
      writeJson(requestsFile, { ...requests(), [id]: now().toISOString() });
      return { id, requestedAt: now().toISOString() };
    }
  };
}
