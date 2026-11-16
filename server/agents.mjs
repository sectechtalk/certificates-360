// Renewal agents: a scheduled task on each target computer (tools/Request-C360Renewal.ps1 -Install, by hand or through
// Defender Live Response) that asks c360 every few minutes for renewals meant for it, so nobody has to run the renewal
// command on that computer by hand.
//   1. -Install makes a random 32-byte agent key on the computer (kept in C:\ProgramData\c360\agent, SYSTEM and
//      Administrators only) and registers it here. c360 stores only its SHA-256 and marks the agent Pending.
//   2. A person presses Trust on the Renewals page. Until then the key opens nothing.
//   3. A trusted agent may act only on renewals whose target is its own computer name: build the CSR, send it, fetch
//      the issued certificate and report the install. It can never create, cancel or submit a renewal.
// Registering again with a different key (reinstall) puts the agent back to Pending; the old key stops at once.
import { createHash, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import path from 'node:path';
import { validTarget } from './renewals.mjs';

const sha256 = b => createHash('sha256').update(b).digest('hex');
const KEY = /^[0-9a-f]{64}$/;
const err = (status, message) => Object.assign(new Error(message), { status });

export function createAgentStore(csrDir, { now = () => new Date() } = {}) {
  const dir = path.join(csrDir, 'agents');
  const file = name => path.join(dir, `${name.toUpperCase()}.json`);
  const load = name => (validTarget(name) && existsSync(file(name)) ? JSON.parse(readFileSync(file(name), 'utf8')) : null);
  const save = a => { mkdirSync(dir, { recursive: true }); writeFileSync(file(a.computer), JSON.stringify(a, null, 1)); return a; };
  const view = a => { if (!a) return null; const { keySha256, ...rest } = a; return rest; };
  const clean = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);

  return {
    dir,
    list() {
      let names = [];
      try { names = readdirSync(dir).filter(n => n.endsWith('.json')); } catch { names = []; }
      return names.map(n => view(load(n.slice(0, -5)))).filter(Boolean).sort((a, b) => a.computer.localeCompare(b.computer));
    },
    get: name => view(load(name)),
    register({ computer, key, version } = {}) {
      if (!validTarget(computer)) throw err(400, 'computer must be a computer name (letters, digits, hyphen)');
      if (typeof key !== 'string' || !KEY.test(key)) throw err(400, 'key must be 64 hex characters');
      const at = now().toISOString(), keySha256 = sha256(key), old = load(computer);
      if (old && old.keySha256 === keySha256) return view(save({ ...old, version: clean(version, 40) || old.version || null, lastSeen: at }));
      return view(save({ computer: computer.toUpperCase(), keySha256, status: 'Pending', registeredAt: at, trustedAt: null,
        lastSeen: at, version: clean(version, 40) || null, replacedKey: Boolean(old) }));
    },
    trust(name) {
      const a = load(name);
      if (!a) throw err(404, 'unknown agent');
      if (a.status !== 'Trusted') { a.status = 'Trusted'; a.trustedAt = now().toISOString(); save(a); }
      return view(a);
    },
    remove(name) {
      if (!load(name)) throw err(404, 'unknown agent');
      rmSync(file(name), { force: true });
      return { removed: name.toUpperCase() };
    },
    // Checks the agent headers. Returns the agent (any status) when the key matches, else null. Updates lastSeen.
    authenticate(name, key) {
      const a = load(name);
      if (!a || typeof key !== 'string' || !KEY.test(key)) return null;
      if (!timingSafeEqual(Buffer.from(sha256(key)), Buffer.from(a.keySha256))) return null;
      a.lastSeen = now().toISOString(); save(a);
      return view(a);
    }
  };
}
