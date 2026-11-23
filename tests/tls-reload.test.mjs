process.env.C360_AUTH ??= 'none';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createTlsReloader } from '../server/index.mjs';

test('https certificate: loaded once, reloaded into the running server only when cert.pem or key.pem changes', () => {
  const files = { '/t/cert.pem': { body: 'C1', mtimeMs: 1, size: 2 }, '/t/key.pem': { body: 'K1', mtimeMs: 1, size: 2 } };
  const logs = [], contexts = [];
  const r = createTlsReloader({ cert: '/t/cert.pem', key: '/t/key.pem', read: f => files[f].body, stat: f => files[f], log: l => logs.push(l) });
  assert.deepEqual(r.load(), { cert: 'C1', key: 'K1' });
  const server = { setSecureContext: c => contexts.push(c) };
  assert.equal(r.reloadIfChanged(server), false);
  files['/t/cert.pem'] = { body: 'C2', mtimeMs: 2, size: 2 };
  files['/t/key.pem'] = { body: 'K2', mtimeMs: 2, size: 2 };
  assert.equal(r.reloadIfChanged(server), true);
  assert.deepEqual(contexts, [{ cert: 'C2', key: 'K2' }]);
  assert.equal(r.reloadIfChanged(server), false);
  // A broken new pair keeps the old certificate serving and says so.
  files['/t/cert.pem'] = { body: 'bad', mtimeMs: 3, size: 3 };
  const bad = { setSecureContext: () => { throw new Error('PEM routines::no start line'); } };
  assert.equal(r.reloadIfChanged(bad), false);
  assert.match(logs.at(-1), /keeping the old one/);
});
